// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <net/relay_inventory_queue.h>
#include <net/txrelay_index.h>
#include <net/full_mempool_reconciliation.h>
#include <net/v2_protocol_handler.h>
#include <net_processing.h>
#include <node/snapshot.h>

#include <addrman.h>
#include <avalanche/compactproofs.h>
#include <avalanche/peermanager.h>
#include <avalanche/processor.h>
#include <avalanche/proof.h>
#include <avalanche/stakecontender.h>
#include <avalanche/statistics.h>
#include <avalanche/validation.h>
#include <banman.h>
#include <blockencodings.h>
#include <blockfilter.h>
#include <blockvalidity.h>
#include <chain.h>
#include <chainparams.h>
#include <config.h>
#include <consensus/amount.h>
#include <consensus/validation.h>
#include <hash.h>
#include <headerssync.h>
#include <index/blockfilterindex.h>
#include <invrequest.h>
#include <kernel/chain.h>
#include <kernel/mempool_entry.h>
#include <logging.h>
#include <logging/values.h>
#include <lotus_v2/fast_sync.h>
#include <lotus_v2/signing.h>
#include <merkleblock.h>
#include <net_block_message_cache.h>
#include <net/v2_protocol_handler.h>
#include <netbase.h>
#include <netmessagemaker.h>
#include <node/blockstorage.h>
#include <node/metrics.h>
#include <node/miner.h>
#include <node/snowstorm.h>
#include <node/txadmission.h>
#include <policy/fees.h>
#include <policy/policy.h>
#include <policy/settings.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <random.h>
#include <reverse_iterator.h>
#include <scheduler.h>
#include <streams.h>
#include <timedata.h>
#include <tinyformat.h>
#include <txmempool.h>
#include <txorphanage.h>
#include <util/check.h>
#include <util/parallel_range.h>
#include <util/strencodings.h>
#include <util/thread.h>
#include <util/trace.h>
#include <validation.h>

#include <boost/multi_index/hashed_index.hpp>
#include <boost/multi_index/member.hpp>
#include <boost/multi_index/ordered_index.hpp>
#include <boost/multi_index_container.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <functional>
#include <future>
#include <memory>
#include <numeric>
#include <set>
#include <span>
#include <tuple>
#include <typeinfo>
#include <unordered_set>
#include <utility>

/**
 * How long an avalanche proof has to be known before it can unconditionally
 * be relayed.
 */
static constexpr auto UNCONDITIONAL_RELAY_DELAY = 2min;
/** Most transactions the admission thread takes into one staged batch. */
static constexpr size_t TX_ADMISSION_MAX_BATCH{256};
/**
 * Longest SendMessages defers a peer's block sync checks because cs_main is busy.
 */
static constexpr auto MAX_BLOCK_SYNC_DEFERRAL{1s};
/** How long the idle admission thread waits before checking for shutdown. */
static constexpr auto TX_ADMISSION_IDLE_WAIT{100ms};
/**
 * Headers download timeout.
 * Timeout = base + per_header * (expected number of headers)
 */
static constexpr auto HEADERS_DOWNLOAD_TIMEOUT_BASE = 15min;
static constexpr auto HEADERS_DOWNLOAD_TIMEOUT_PER_HEADER = 1ms;
/** How long to wait for a peer to respond to a getheaders request */
static constexpr auto HEADERS_RESPONSE_TIME{2min};
/**
 * Protect at least this many outbound peers from disconnection due to
 * slow/behind headers chain.
 */
static constexpr int32_t MAX_OUTBOUND_PEERS_TO_PROTECT_FROM_DISCONNECT = 4;
/** Timeout for (unprotected) outbound peers to sync to our chainwork */
static constexpr auto CHAIN_SYNC_TIMEOUT{20min};
/** How frequently to check for stale tips */
static constexpr auto STALE_CHECK_INTERVAL{2min};
/** How frequently to check for extra outbound peers and disconnect. */
static constexpr auto EXTRA_PEER_CHECK_INTERVAL{45s};
/**
 * Minimum time an outbound-peer-eviction candidate must be connected for, in
 * order to evict
 */
static constexpr auto MINIMUM_CONNECT_TIME{30s};
/** SHA256("main address relay")[0:8] */
static constexpr uint64_t RANDOMIZER_ID_ADDRESS_RELAY = 0x3cac0035b5866b90ULL;
/// Age after which a stale block will no longer be served if requested as
/// protection against fingerprinting. Set to one month, denominated in seconds.
static constexpr int STALE_RELAY_AGE_LIMIT = 30 * 24 * 60 * 60;
/// Age after which a block is considered historical for purposes of rate
/// limiting block relay. Set to one week, denominated in seconds.
static constexpr int HISTORICAL_BLOCK_AGE = 7 * 24 * 60 * 60;
/**
 * Time between pings automatically sent out for latency probing and keepalive.
 */
static constexpr auto PING_INTERVAL{2min};
/** The maximum number of entries in a locator */
static const unsigned int MAX_LOCATOR_SZ = 101;
/** The maximum number of entries in an 'inv' protocol message */
static const unsigned int MAX_INV_SZ = 50000;
static_assert(MAX_PROTOCOL_MESSAGE_LENGTH > MAX_INV_SZ * sizeof(CInv),
              "Max protocol message length must be greater than largest "
              "possible INV message");

/** Minimum time between 2 successives getavaaddr messages from the same peer */
static constexpr auto GETAVAADDR_INTERVAL{2min};

/**
 * Minimum time between 2 successive getavaproofs messages from the same peer
 */
static constexpr auto GETAVAPROOFS_INTERVAL{1min};

/**
 * Maximum number of failed avaproof registrations (e.g. missing UTXO, immature,
 * conflicting, rejected, cooldown) a peer may send within
 * AVALANCHE_INVALID_AVAPROOFS_INTERVAL before being discouraged.
 */
static constexpr size_t AVALANCHE_MAX_INVALID_AVAPROOFS{10};
/**
 * Interval to look back for bad avaproofs.
 */
static constexpr auto AVALANCHE_INVALID_AVAPROOFS_INTERVAL{1h};

/**
 * If no proof was requested from a compact proof message after this timeout
 * expired, the proof radix tree can be cleaned up.
 */
static constexpr auto AVALANCHE_AVAPROOFS_TIMEOUT{2min};

/// Maximum number of stalled avalanche txids to store per peer.
static constexpr size_t MAX_AVALANCHE_STALLED_TXIDS_PER_PEER{100};

struct DataRequestParameters {
    /**
     * Maximum number of in-flight data requests from a peer. It is not a hard
     * limit, but the threshold at which point the overloaded_peer_delay kicks
     * in.
     */
    const size_t max_peer_request_in_flight;

    /**
     * Maximum number of inventories to consider for requesting, per peer. It
     * provides a reasonable DoS limit to per-peer memory usage spent on
     * announcements. It does not cover a peer announcing at full rate for
     * long while the data does not arrive: at our own default rate cap
     * (DEFAULT_TXRELAY_RATE_MAX), TX_REQUEST_PARAMS' limit is reached in tens
     * of milliseconds.
     */
    const size_t max_peer_announcements;

    /** How long to delay requesting data from non-preferred peers */
    const std::chrono::milliseconds nonpref_peer_delay;

    /**
     * How long to delay requesting data from overloaded peers (see
     * max_peer_request_in_flight).
     */
    const std::chrono::milliseconds overloaded_peer_delay;

    /**
     * How long to wait (in microseconds) before a data request from an
     * additional peer.
     */
    const std::chrono::microseconds getdata_interval;

    /**
     * Permission flags a peer requires to bypass the request limits tracking
     * limits and delay penalty.
     */
    const NetPermissionFlags bypass_request_limits_permissions;
};

static constexpr DataRequestParameters TX_REQUEST_PARAMS{
    100,                             // max_peer_request_in_flight
    5000,                            // max_peer_announcements
    std::chrono::milliseconds{200},  // nonpref_peer_delay
    std::chrono::milliseconds{2000}, // overloaded_peer_delay
    std::chrono::seconds(60),        // getdata_interval
    NetPermissionFlags::Relay,       // bypass_request_limits_permissions
};

/**
 * Requests for transactions announced by short id (invshort). Announcements
 * come in per-tick batches and are fetched in one getshorttx per peer per
 * tick, so a peer may have many in flight; a short-id request that is not
 * answered is retried from another announcer after 2 s rather than 60 s.
 */
static constexpr DataRequestParameters SHORTID_REQUEST_PARAMS{
    5000,                            // max_peer_request_in_flight
    100000,                          // max_peer_announcements
    std::chrono::milliseconds{200},  // nonpref_peer_delay
    std::chrono::milliseconds{2000}, // overloaded_peer_delay
    std::chrono::seconds(2),         // getdata_interval
    NetPermissionFlags::Relay,       // bypass_request_limits_permissions
};

static constexpr DataRequestParameters PROOF_REQUEST_PARAMS{
    100,                             // max_peer_request_in_flight
    5000,                            // max_peer_announcements
    std::chrono::milliseconds{200},  // nonpref_peer_delay
    std::chrono::milliseconds{2000}, // overloaded_peer_delay
    std::chrono::seconds(60),        // getdata_interval
    NetPermissionFlags::
        BypassProofRequestLimits, // bypass_request_limits_permissions
};

/**
 * Limit to avoid sending big packets. Not used in processing incoming GETDATA
 * for compatibility.
 */
static const unsigned int MAX_GETDATA_SZ = 1000;
/**
 * Number of blocks that can be requested at any given time from a single peer.
 */
static const int MAX_BLOCKS_IN_TRANSIT_PER_PEER = 16;
/**
 * Default time during which a peer must stall block download progress before
 * being disconnected. The actual timeout is increased temporarily if peers are
 * disconnected for hitting the timeout
 */
static constexpr auto BLOCK_STALLING_TIMEOUT_DEFAULT{2s};
/** Maximum timeout for stalling block download. */
static constexpr auto BLOCK_STALLING_TIMEOUT_MAX{64s};
/**
 * Maximum depth of blocks we're willing to serve as compact blocks to peers
 *  when requested. For older blocks, a regular BLOCK response will be sent.
 */
static const int MAX_CMPCTBLOCK_DEPTH = 5;
/**
 * Maximum depth of blocks we're willing to respond to GETBLOCKTXN requests
 * for.
 */
static const int MAX_BLOCKTXN_DEPTH = 10;
static_assert(MAX_BLOCKTXN_DEPTH <= MIN_BLOCKS_TO_KEEP,
              "MAX_BLOCKTXN_DEPTH too high");
/**
 * Size of the "block download window": how far ahead of our current height do
 * we fetch? Larger windows tolerate larger download speed differences between
 * peer, but increase the potential degree of disordering of blocks on disk
 * (which make reindexing and pruning harder). We'll probably
 *  want to make this a per-peer adaptive value at some point.
 */
static const unsigned int BLOCK_DOWNLOAD_WINDOW = 1024;
/**
 * Block download timeout base, expressed in multiples of the block interval
 * (i.e. 10 min)
 */
static constexpr double BLOCK_DOWNLOAD_TIMEOUT_BASE = 1;
/**
 * Additional block download timeout per parallel downloading peer (i.e. 5 min)
 */
static constexpr double BLOCK_DOWNLOAD_TIMEOUT_PER_PEER = 0.5;
/**
 * Maximum number of headers to announce when relaying blocks with headers
 * message.
 */
static const unsigned int MAX_BLOCKS_TO_ANNOUNCE = 8;
/** Minimum blocks required to signal NODE_NETWORK_LIMITED */
static const unsigned int NODE_NETWORK_LIMITED_MIN_BLOCKS = 288;
/**
 * Average delay between local address broadcasts.
 */
static constexpr auto AVG_LOCAL_ADDRESS_BROADCAST_INTERVAL{24h};
/**
 * Average delay between peer address broadcasts.
 */
static constexpr auto AVG_ADDRESS_BROADCAST_INTERVAL{30s};
/** Delay between rotating the peers we relay a particular address to */
static constexpr auto ROTATE_ADDR_RELAY_DEST_INTERVAL{24h};

/** The number of most recently announced proofs a peer can request. */
static constexpr unsigned int PROOF_INVENTORY_MAX_RECENT_RELAY = 3500;

/**
 * Average delay between feefilter broadcasts
 */
static constexpr auto AVG_FEEFILTER_BROADCAST_INTERVAL{10min};
/**
 * Maximum feefilter broadcast delay after significant change.
 */
static constexpr auto MAX_FEEFILTER_CHANGE_DELAY{5min};
/**
 * Maximum number of compact filters that may be requested with one
 * getcfilters. See BIP 157.
 */
static constexpr uint32_t MAX_GETCFILTERS_SIZE = 1000;
/**
 * Maximum number of cf hashes that may be requested with one getcfheaders. See
 * BIP 157.
 */
static constexpr uint32_t MAX_GETCFHEADERS_SIZE = 2000;
/**
 * the maximum percentage of addresses from our addrman to return in response
 * to a getaddr message.
 */
static constexpr size_t MAX_PCT_ADDR_TO_SEND = 23;
/**
 * The maximum rate of address records we're willing to process on average. Can
 * be bypassed using the NetPermissionFlags::Addr permission.
 */
static constexpr double MAX_ADDR_RATE_PER_SECOND{0.1};
/**
 * The soft limit of the address processing token bucket (the regular
 * MAX_ADDR_RATE_PER_SECOND based increments won't go above this, but the
 * MAX_ADDR_TO_SEND increment following GETADDR is exempt from this limit).
 */
static constexpr size_t MAX_ADDR_PROCESSING_TOKEN_BUCKET{MAX_ADDR_TO_SEND};
/** The compactblocks version we support. See BIP 152. */
static constexpr uint64_t CMPCTBLOCKS_VERSION{1};

// Internal stuff
namespace {
/**
 * Blocks that are in flight, and that are in the queue to be downloaded.
 */
struct QueuedBlock {
    /**
     * BlockIndex. We must have this since we only request blocks when we've
     * already validated the header.
     */
    const CBlockIndex *pindex;
    /** Optional, used for CMPCTBLOCK downloads */
    std::unique_ptr<PartiallyDownloadedBlock> partialBlock;
};

struct StalledTxId {
    TxId txid;
    std::chrono::seconds timeAdded;

    StalledTxId(TxId txid_, std::chrono::seconds timeAdded_)
        : txid(txid_), timeAdded(timeAdded_) {};
};

struct by_txid {};
struct by_time {};

using StalledTxIdSet = boost::multi_index_container<
    StalledTxId,
    boost::multi_index::indexed_by<
        // sort by txid
        boost::multi_index::hashed_unique<
            boost::multi_index::tag<by_txid>,
            boost::multi_index::member<StalledTxId, TxId, &StalledTxId::txid>,
            SaltedTxIdHasher>,
        // sort by timeAdded
        boost::multi_index::ordered_non_unique<
            boost::multi_index::tag<by_time>,
            boost::multi_index::member<StalledTxId, std::chrono::seconds,
                                       &StalledTxId::timeAdded>>>>;

/**
 * Data structure for an individual peer. This struct is not protected by
 * cs_main since it does not contain validation-critical data.
 *
 * Memory is owned by shared pointers and this object is destructed when
 * the refcount drops to zero.
 *
 * Mutexes inside this struct must not be held when locking m_peer_mutex.
 *
 * TODO: move most members from CNodeState to this structure.
 * TODO: move remaining application-layer data members from CNode to this
 * structure.
 */
struct Peer {
    /** Same id as the CNode object for this peer */
    const NodeId m_id{0};

    /**
     * Services we offered to this peer.
     *
     * This is supplied by CConnman during peer initialization. It's const
     * because there is no protocol defined for renegotiating services
     * initially offered to a peer. The set of local services we offer should
     * not change after initialization.
     *
     * An interesting example of this is NODE_NETWORK and initial block
     * download: a node which starts up from scratch doesn't have any blocks
     * to serve, but still advertises NODE_NETWORK because it will eventually
     * fulfill this role after IBD completes. P2P code is written in such a
     * way that it can gracefully handle peers who don't make good on their
     * service advertisements.
     */
    const ServiceFlags m_our_services;

    /** Services this peer offered to us. */
    std::atomic<ServiceFlags> m_their_services{NODE_NONE};

    /** Protects misbehavior data members */
    Mutex m_misbehavior_mutex;
    /**
     * Whether this peer should be disconnected and marked as discouraged
     * (unless it has NetPermissionFlags::NoBan permission).
     */
    bool m_should_discourage GUARDED_BY(m_misbehavior_mutex){false};

    /** Protects block inventory data members */
    Mutex m_block_inv_mutex;
    /**
     * List of blocks that we'll anounce via an `inv` message.
     * There is no final sorting before sending, as they are always sent
     * immediately and in the order requested.
     */
    std::vector<BlockHash> m_blocks_for_inv_relay GUARDED_BY(m_block_inv_mutex);
    /**
     * Unfiltered list of blocks that we'd like to announce via a `headers`
     * message. If we can't announce via a `headers` message, we'll fall back to
     * announcing via `inv`.
     */
    std::vector<BlockHash>
        m_blocks_for_headers_relay GUARDED_BY(m_block_inv_mutex);

    /**
     * The final block hash that we sent in an `inv` message to this peer.
     * When the peer requests this block, we send an `inv` message to trigger
     * the peer to request the next sequence of block hashes.
     * Most peers use headers-first syncing, which doesn't use this mechanism
     */
    BlockHash m_continuation_block GUARDED_BY(m_block_inv_mutex){};

    /** This peer's reported block height when we connected */
    std::atomic<int> m_starting_height{-1};

    /** The pong reply we're expecting, or 0 if no pong expected. */
    std::atomic<uint64_t> m_ping_nonce_sent{0};
    /** When the last ping was sent, or 0 if no ping was ever sent */
    std::atomic<std::chrono::microseconds> m_ping_start{0us};
    /** Whether a ping has been requested by the user */
    std::atomic<bool> m_ping_queued{false};

    /**
     * Nucleation relay features (txrelay::Feature) this peer offered in
     * sendinvshort that we also support: we may use them towards it.
     */
    std::atomic<uint64_t> m_txrelay_features{0};
    /** Whether the Snowstorm host has been told about this peer */
    std::atomic<bool> m_snowstorm_announced{false};
    /** What this peer last said in ssstate */
    std::atomic<bool> m_snowstorm_peer_ready{false};
    std::atomic<bool> m_snowstorm_peer_exclusive{false};
    /** What we last said to this peer, or a value no flags can take */
    uint16_t m_snowstorm_state_sent GUARDED_BY(NetEventsInterface::g_msgproc_mutex){UINT16_MAX};

    /**
     * The feerate in the most recent BIP133 `feefilter` message sent to the
     * peer.
     * It is *not* a p2p protocol violation for the peer to send us
     * transactions with a lower fee rate than this. See BIP133.
     */
    Amount m_fee_filter_sent GUARDED_BY(NetEventsInterface::g_msgproc_mutex){
        Amount::zero()};
    std::chrono::microseconds m_next_send_feefilter
        GUARDED_BY(NetEventsInterface::g_msgproc_mutex){0};

    struct TxRelay {
        mutable RecursiveMutex m_bloom_filter_mutex;
        /**
         * Whether the peer wishes to receive transaction announcements.
         *
         * This is initially set based on the fRelay flag in the received
         * `version` message. If initially set to false, it can only be flipped
         * to true if we have offered the peer NODE_BLOOM services and it sends
         * us a `filterload` or `filterclear` message. See BIP37.
         */
        bool m_relay_txs GUARDED_BY(m_bloom_filter_mutex){false};
        /**
         * A bloom filter for which transactions to announce to the peer.
         * See BIP37.
         */
        std::unique_ptr<CBloomFilter>
            m_bloom_filter PT_GUARDED_BY(m_bloom_filter_mutex)
                GUARDED_BY(m_bloom_filter_mutex){nullptr};

        mutable RecursiveMutex m_tx_inventory_mutex;
        /**
         * A filter of all the txids that the peer has announced to us or we
         * have announced to the peer. We use this to avoid announcing
         * the same txid to a peer that already has the transaction.
         */
        CRollingBloomFilter m_tx_inventory_known_filter
            GUARDED_BY(m_tx_inventory_mutex){50000, 0.000001};
        /** Pending IDs ranked by cached admission incarnation. Suffix refresh
         * and authoritative selection restore current order before emission.
         * Body ownership is confined to bounded chunks, not backlog. */
        txrelay::RelayInventoryQueue m_tx_inventory_to_send
            GUARDED_BY(m_tx_inventory_mutex);
        /**
         * Whether the peer has requested us to send our complete mempool. Only
         * permitted if the peer has NetPermissionFlags::Mempool.
         * See BIP35.
         */
        bool m_send_mempool GUARDED_BY(m_tx_inventory_mutex){false};
        /**
         * Whether transactions may be queued for announcement to this peer.
         * Set by the first SendMessages after the version handshake, so
         * transactions received during the handshake are not announced
         * as soon as it completes (which would reveal their arrival time).
         */
        bool m_relay_ready GUARDED_BY(m_tx_inventory_mutex){false};
        /**
         * The relay tick (monotonic clock, see NextRelayTick) at or after
         * which we next send this peer transaction announcements.
         */
        std::chrono::microseconds
            m_next_tx_tick GUARDED_BY(m_tx_inventory_mutex){0};
        /**
         * The mempool sequence num at which we sent the last `inv` message to
         * this peer. Can relay txs with lower sequence numbers than this (see
         * CTxMempool::info_for_relay).
         */
        uint64_t m_last_inv_sequence GUARDED_BY(m_tx_inventory_mutex){1};

        /**
         * Minimum fee rate with which to filter transaction announcements to
         * this node. See BIP133.
         */
        std::atomic<Amount> m_fee_filter_received{Amount::zero()};

        /**
         * A set of avalanche stalled txids that we can relay to this peer.
         */
        StalledTxIdSet
            m_avalanche_stalled_txids GUARDED_BY(m_tx_inventory_mutex);
    };

    /*
     * Initializes a TxRelay struct for this peer. Can be called at most once
     * for a peer.
     */
    TxRelay *SetTxRelay() EXCLUSIVE_LOCKS_REQUIRED(!m_tx_relay_mutex) {
        LOCK(m_tx_relay_mutex);
        Assume(!m_tx_relay);
        m_tx_relay = std::make_unique<Peer::TxRelay>();
        return m_tx_relay.get();
    };

    TxRelay *GetTxRelay() EXCLUSIVE_LOCKS_REQUIRED(!m_tx_relay_mutex) {
        return WITH_LOCK(m_tx_relay_mutex, return m_tx_relay.get());
    };
    const TxRelay *GetTxRelay() const
        EXCLUSIVE_LOCKS_REQUIRED(!m_tx_relay_mutex) {
        return WITH_LOCK(m_tx_relay_mutex, return m_tx_relay.get());
    };

    struct ProofRelay {
        mutable RecursiveMutex m_proof_inventory_mutex;
        std::set<avalanche::ProofId>
            m_proof_inventory_to_send GUARDED_BY(m_proof_inventory_mutex);
        // Prevent sending proof invs if the peer already knows about them
        CRollingBloomFilter m_proof_inventory_known_filter
            GUARDED_BY(m_proof_inventory_mutex){10000, 0.000001};
        /**
         * A rolling bloom filter of all announced Proofs CInvs to this peer.
         * Allocated when the first proof is announced to the peer, so peers
         * that are never sent a proof do not pay for it.
         */
        std::unique_ptr<CRollingBloomFilter> m_recently_announced_proofs
            GUARDED_BY(NetEventsInterface::g_msgproc_mutex);

        void AddRecentlyAnnouncedProof(const avalanche::ProofId &proofid)
            EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex) {
            if (!m_recently_announced_proofs) {
                m_recently_announced_proofs =
                    std::make_unique<CRollingBloomFilter>(
                        PROOF_INVENTORY_MAX_RECENT_RELAY, 0.000001);
            }
            m_recently_announced_proofs->insert(proofid);
        }
        std::chrono::microseconds m_next_inv_send_time{0};

        RadixTree<const avalanche::Proof, avalanche::ProofRadixTreeAdapter>
            sharedProofs;
        std::atomic<std::chrono::seconds> lastSharedProofsUpdate{0s};
        std::atomic<bool> compactproofs_requested{false};
    };

    /**
     * Proof relay data. Will be a nullptr if we're not relaying
     * proofs with this peer
     */
    const std::unique_ptr<ProofRelay> m_proof_relay;

    /**
     * Next time we will consider a getavaaddr message from this peer.
     */
    std::chrono::seconds
        m_next_getavaaddr GUARDED_BY(NetEventsInterface::g_msgproc_mutex){0s};

    /**
     * Next time we will consider a getavaproofs message from this peer.
     */
    std::chrono::seconds
        m_next_getavaproofs GUARDED_BY(NetEventsInterface::g_msgproc_mutex){0s};

    /**
     * Timestamps of recent failed avaproof registrations from this peer
     * (missing UTXO, immature, conflicting, rejected, cooldown), used as a
     * sliding window for rate-limiting.
     */
    std::vector<std::chrono::seconds> m_invalid_avaproof_times
        GUARDED_BY(NetEventsInterface::g_msgproc_mutex);

    /**
     * A vector of addresses to send to the peer, limited to MAX_ADDR_TO_SEND.
     */
    std::vector<CAddress>
        m_addrs_to_send GUARDED_BY(NetEventsInterface::g_msgproc_mutex);
    /**
     * Probabilistic filter to track recent addr messages relayed with this
     * peer. Used to avoid relaying redundant addresses to this peer.
     *
     *  We initialize this filter for outbound peers (other than
     *  block-relay-only connections) or when an inbound peer sends us an
     *  address related message (ADDR, ADDRV2, GETADDR).
     *
     *  Presence of this filter must correlate with m_addr_relay_enabled.
     **/
    std::unique_ptr<CRollingBloomFilter>
        m_addr_known GUARDED_BY(NetEventsInterface::g_msgproc_mutex);
    /**
     * Whether we are participating in address relay with this connection.
     *
     * We set this bool to true for outbound peers (other than
     * block-relay-only connections), or when an inbound peer sends us an
     * address related message (ADDR, ADDRV2, GETADDR).
     *
     * We use this bool to decide whether a peer is eligible for gossiping
     * addr messages. This avoids relaying to peers that are unlikely to
     * forward them, effectively blackholing self announcements. Reasons
     * peers might support addr relay on the link include that they connected
     * to us as a block-relay-only peer or they are a light client.
     *
     * This field must correlate with whether m_addr_known has been
     * initialized.
     */
    std::atomic_bool m_addr_relay_enabled{false};
    /** Whether a getaddr request to this peer is outstanding. */
    bool m_getaddr_sent GUARDED_BY(NetEventsInterface::g_msgproc_mutex){false};
    /** Guards address sending timers. */
    mutable Mutex m_addr_send_times_mutex;
    /** Time point to send the next ADDR message to this peer. */
    std::chrono::microseconds
        m_next_addr_send GUARDED_BY(m_addr_send_times_mutex){0};
    /** Time point to possibly re-announce our local address to this peer. */
    std::chrono::microseconds
        m_next_local_addr_send GUARDED_BY(m_addr_send_times_mutex){0};
    /**
     * Whether the peer has signaled support for receiving ADDRv2 (BIP155)
     * messages, indicating a preference to receive ADDRv2 instead of ADDR ones.
     */
    std::atomic_bool m_wants_addrv2{false};
    /** Whether this peer has already sent us a getaddr message. */
    bool m_getaddr_recvd GUARDED_BY(NetEventsInterface::g_msgproc_mutex){false};
    /** Guards m_addr_token_bucket */
    mutable Mutex m_addr_token_bucket_mutex;
    /**
     * Number of addresses that can be processed from this peer. Start at 1
     * to permit self-announcement.
     */
    double m_addr_token_bucket GUARDED_BY(m_addr_token_bucket_mutex){1.0};
    /** When m_addr_token_bucket was last updated */
    std::chrono::microseconds
        m_addr_token_timestamp GUARDED_BY(NetEventsInterface::g_msgproc_mutex){
            GetTime<std::chrono::microseconds>()};
    /** Total number of addresses that were dropped due to rate limiting. */
    std::atomic<uint64_t> m_addr_rate_limited{0};
    /**
     * Total number of addresses that were processed (excludes rate-limited
     * ones).
     */
    std::atomic<uint64_t> m_addr_processed{0};

    /**
     * Whether we've sent this peer a getheaders in response to an inv prior to
     * initial-headers-sync completing
     */
    bool m_inv_triggered_getheaders_before_sync
        GUARDED_BY(NetEventsInterface::g_msgproc_mutex){false};

    /** Protects m_getdata_requests **/
    Mutex m_getdata_requests_mutex;
    /** Work queue of items requested by this peer **/
    std::deque<CInv> m_getdata_requests GUARDED_BY(m_getdata_requests_mutex);

    /** Time of the last getheaders message to this peer */
    NodeClock::time_point m_last_getheaders_timestamp
        GUARDED_BY(NetEventsInterface::g_msgproc_mutex){};

    /** Protects m_headers_sync **/
    Mutex m_headers_sync_mutex;
    /**
     * Headers-sync state for this peer (eg for initial sync, or syncing large
     * reorgs)
     **/
    std::unique_ptr<HeadersSyncState>
        m_headers_sync PT_GUARDED_BY(m_headers_sync_mutex)
            GUARDED_BY(m_headers_sync_mutex){};

    /** Whether we've sent our peer a sendheaders message. **/
    std::atomic<bool> m_sent_sendheaders{false};

    /** Whether we consider this a preferred download peer. */
    std::atomic<bool> m_preferred_download{false};

    /** Whether we've started headers synchronization with this peer. */
    std::atomic<bool> m_sync_started{false};
    /** The last block this peer told us of over V2 that SendMessages recorded. */
    BlockHash m_last_v2_known_block
        GUARDED_BY(NetEventsInterface::g_msgproc_mutex){};

    /** When SendMessages last ran the block sync checks for this peer. */
    SteadyClock::time_point m_last_block_sync_pass
        GUARDED_BY(NetEventsInterface::g_msgproc_mutex){};

    /** When to potentially disconnect peer for stalling headers download */
    std::chrono::microseconds m_headers_sync_timeout
        GUARDED_BY(NetEventsInterface::g_msgproc_mutex){0us};

    /**
     * Whether this peer wants invs or headers (when possible) for block
     * announcements
     */
    bool m_prefers_headers GUARDED_BY(NetEventsInterface::g_msgproc_mutex){
        false};

    /**
     * Parallel admission: this peer's transactions queued for, or in, the
     * admission thread whose verdicts have not been handled yet. While
     * nonzero, the peer's other messages wait (m_tx_admission_held_msg), so
     * they are handled after its transactions, as with serial admission.
     */
    size_t m_tx_admission_pending
        GUARDED_BY(NetEventsInterface::g_msgproc_mutex){0};
    /** A non-transaction message read while transactions were pending. */
    std::optional<CNetMessage>
        m_tx_admission_held_msg GUARDED_BY(NetEventsInterface::g_msgproc_mutex);
    // Declared before held bodies so destruction releases the bodies first.
    /** Compact-response reservations follow held bodies through disconnect. */
    std::vector<node::TxAdmissionRetainedBudget::Reservation>
        m_tx_admission_held_budgets GUARDED_BY(NetEventsInterface::g_msgproc_mutex);

    /**
     * Transactions that could not be queued yet, in arrival order: an
     * earlier copy is still in admission (handled after that copy's verdict,
     * as a serial node would), or the admission queue was full.
     */
    std::deque<CTransactionRef>
        m_tx_admission_held_txs GUARDED_BY(NetEventsInterface::g_msgproc_mutex);

    /** A coalesced decode failure, handled after its decoded prefix. */
    std::exception_ptr m_tx_admission_exception
        GUARDED_BY(NetEventsInterface::g_msgproc_mutex);

    explicit Peer(NodeId id, ServiceFlags our_services, bool fRelayProofs)
        : m_id(id), m_our_services{our_services},
          m_proof_relay(fRelayProofs ? std::make_unique<ProofRelay>()
                                     : nullptr) {
        m_invalid_avaproof_times.reserve(AVALANCHE_MAX_INVALID_AVAPROOFS);
    }

private:
    mutable Mutex m_tx_relay_mutex;

    /** Transaction relay data. May be a nullptr. */
    std::unique_ptr<TxRelay> m_tx_relay GUARDED_BY(m_tx_relay_mutex);
};

using PeerRef = std::shared_ptr<Peer>;

/**
 * Maintain validation-specific state about nodes, protected by cs_main, instead
 * by CNode's own locks. This simplifies asynchronous operation, where
 * processing of incoming data is done after the ProcessMessage call returns,
 * and we're no longer holding the node's locks.
 */
struct CNodeState {
    //! The best known block we know this peer has announced.
    const CBlockIndex *pindexBestKnownBlock{nullptr};
    //! The hash of the last unknown block this peer has announced.
    BlockHash hashLastUnknownBlock{};
    //! The last full block we both have.
    const CBlockIndex *pindexLastCommonBlock{nullptr};
    //! The best header we have sent our peer.
    const CBlockIndex *pindexBestHeaderSent{nullptr};
    //! Whether we've started headers synchronization with this peer.
    bool fSyncStarted{false};
    //! Since when we're stalling block download progress (in microseconds), or
    //! 0.
    std::chrono::microseconds m_stalling_since{0us};
    std::list<QueuedBlock> vBlocksInFlight;
    //! When the first entry in vBlocksInFlight started downloading. Don't care
    //! when vBlocksInFlight is empty.
    std::chrono::microseconds m_downloading_since{0us};
    //! Whether we consider this a preferred download peer.
    bool fPreferredDownload{false};
    /**
     * Whether this peer wants invs or cmpctblocks (when possible) for block
     * announcements.
     */
    bool m_requested_hb_cmpctblocks{false};
    /** Whether this peer will send us cmpctblocks if we request them. */
    bool m_provides_cmpctblocks{false};

    /**
     * State used to enforce CHAIN_SYNC_TIMEOUT and EXTRA_PEER_CHECK_INTERVAL
     * logic.
     *
     * Both are only in effect for outbound, non-manual, non-protected
     * connections. Any peer protected (m_protect = true) is not chosen for
     * eviction. A peer is marked as protected if all of these are true:
     *   - its connection type is IsBlockOnlyConn() == false
     *   - it gave us a valid connecting header
     *   - we haven't reached MAX_OUTBOUND_PEERS_TO_PROTECT_FROM_DISCONNECT yet
     *   - it has a better chain than we have
     *
     * CHAIN_SYNC_TIMEOUT:  if a peer's best known block has less work than our
     * tip, set a timeout CHAIN_SYNC_TIMEOUT in the future:
     *   - If at timeout their best known block now has more work than our tip
     * when the timeout was set, then either reset the timeout or clear it
     * (after comparing against our current tip's work)
     *   - If at timeout their best known block still has less work than our tip
     * did when the timeout was set, then send a getheaders message, and set a
     * shorter timeout, HEADERS_RESPONSE_TIME seconds in future. If their best
     * known block is still behind when that new timeout is reached, disconnect.
     *
     * EXTRA_PEER_CHECK_INTERVAL: after each interval, if we have too many
     * outbound peers, drop the outbound one that least recently announced us a
     * new block.
     */
    struct ChainSyncTimeoutState {
        //! A timeout used for checking whether our peer has sufficiently
        //! synced.
        std::chrono::seconds m_timeout{0s};
        //! A header with the work we require on our peer's chain.
        const CBlockIndex *m_work_header{nullptr};
        //! After timeout is reached, set to true after sending getheaders.
        bool m_sent_getheaders{false};
        //! Whether this peer is protected from disconnection due to a bad/slow
        //! chain.
        bool m_protect{false};
    };

    ChainSyncTimeoutState m_chain_sync;

    //! Time of last new block announcement
    int64_t m_last_block_announcement{0};

    //! Whether this peer is an inbound connection
    const bool m_is_inbound;

    CNodeState(bool is_inbound) : m_is_inbound(is_inbound) {}
};

class PeerManagerImpl final : public PeerManager,
                              public lotus::v2::net::TxRelayEpochProvider {
public:
    PeerManagerImpl(CConnman &connman, AddrMan &addrman, BanMan *banman,
                    ChainstateManager &chainman, CTxMemPool &pool,
                    avalanche::Processor *const avalanche, Options opts);

    /** Overridden from CValidationInterface. */
    void BlockConnected(ChainstateRole role,
                        const std::shared_ptr<const CBlock> &pblock,
                        const CBlockIndex *pindexConnected) override
        EXCLUSIVE_LOCKS_REQUIRED(!cs_txrequest, !m_recent_confirmed_transactions_mutex);
    void BlockDisconnected(const std::shared_ptr<const CBlock> &block,
                           const CBlockIndex *pindex) override
        EXCLUSIVE_LOCKS_REQUIRED(!m_recent_confirmed_transactions_mutex);
    void UpdatedBlockTip(const CBlockIndex *pindexNew,
                         const CBlockIndex *pindexFork,
                         bool fInitialDownload) override
        EXCLUSIVE_LOCKS_REQUIRED(!m_recent_rejects_mutex, !m_peer_mutex);
    bool WantsSpentCoinsInMempoolNotification() const override { return false; }
    void TransactionAddedToMempool(const CTransactionRef &tx,
                                   std::shared_ptr<const std::vector<Coin>>,
                                   uint64_t) override {
        m_txrelay_index.Add(tx->GetId(), GetTime<std::chrono::microseconds>());
    }
    void TransactionsAddedToMempoolBatch(
        const std::vector<MempoolAddedBatchItem> &items,
        int64_t) override {
        std::vector<CTransactionRef> txs;
        txs.reserve(items.size());
        for (const auto &item : items) {
            if (item.tx) {
                txs.push_back(item.tx);
            }
        }
        m_txrelay_index.AddBatch(txs, GetTime<std::chrono::microseconds>());
    }
    void TransactionRemovedFromMempool(const CTransactionRef &tx,
                                       MemPoolRemovalReason,
                                       uint64_t) override {
        m_txrelay_index.Remove(tx->GetId());
    }

    /** Implement TxRelayEpochProvider (for the Merklix handler) */
    std::optional<std::pair<uint64_t, uint64_t>>
    RelayEpochKey(const uint256 &context_id) const override {
        const auto key{m_txrelay_index.FindEpoch(context_id)};
        if (!key) {
            return std::nullopt;
        }
        return std::make_pair(key->k0, key->k1);
    }
    uint64_t RelayShortIdMask() const override {
        const unsigned bits{m_txrelay_index.ShortIdBits()};
        return bits >= 64 ? ~uint64_t{0} : (uint64_t{1} << bits) - 1;
    }
    std::vector<CTransactionRef>
    ResolveRelayShortIds(const uint256 &context_id,
                         const std::vector<uint64_t> &short_ids,
                         NodeId peer_id) const override
        EXCLUSIVE_LOCKS_REQUIRED(!m_peer_mutex);
    std::optional<std::vector<CTransactionRef>>
    RelayReconSet(const uint256 &context_id) const override;
    void AddRelayShortIdAnnouncements(
        const CNode &node, const uint256 &epoch_id,
        const std::vector<uint64_t> &short_ids) override
        EXCLUSIVE_LOCKS_REQUIRED(!cs_txrequest, !m_peer_mutex) {
        const auto now{GetTime<std::chrono::microseconds>()};
        const bool preferred = isPreferredDownloadPeer(node);
        LOCK(cs_txrequest);
        for (const uint64_t short_id : short_ids) {
            AddTxAnnouncement(
                node, TxId{txrelay::ShortIdRequestKey(epoch_id, short_id)}, now,
                SHORTID_REQUEST_PARAMS, preferred);
        }
    }
    bool HaveRelayShortId(const uint256 &context_id,
                          uint64_t short_id) const override {
        return m_txrelay_index.Find(context_id, short_id) ==
               txrelay::TxRelayIndex::Lookup::HAVE;
    }
    std::vector<CTransactionRef> FilterRequestedShortTxResponse(
        NodeId peer_id, const uint256 &epoch_id,
        std::span<const CTransactionRef> txs,
        bool allow_unsolicited) override
        EXCLUSIVE_LOCKS_REQUIRED(!cs_txrequest, g_msgproc_mutex, !m_peer_mutex);
    void ProcessShortTxResponse(CNode &node,
                                std::span<const CTransactionRef> txs) override
        EXCLUSIVE_LOCKS_REQUIRED(!m_recent_rejects_mutex, !cs_txrequest, g_msgproc_mutex, !m_peer_mutex,
                                 !m_recent_confirmed_transactions_mutex);
    void BlockChecked(const CBlock &block,
                      const BlockValidationState &state) override
        EXCLUSIVE_LOCKS_REQUIRED(!m_peer_mutex);
    void NewPoWValidBlock(const CBlockIndex *pindex,
                          const std::shared_ptr<const CBlock> &pblock) override
        EXCLUSIVE_LOCKS_REQUIRED(!m_most_recent_block_mutex);

    /** Implement NetEventsInterface */
    void InitializeNode(const Config &config, CNode &node,
                        ServiceFlags our_services) override
        EXCLUSIVE_LOCKS_REQUIRED(!cs_txrequest, !m_peer_mutex);
    void FinalizeNode(const Config &config, const CNode &node) override
        EXCLUSIVE_LOCKS_REQUIRED(!cs_txrequest, !m_peer_mutex, !cs_proofrequest,
                                 !m_headers_presync_mutex);
    void PrepareMessageTurn(Span<CNode *const> nodes,
                            const std::atomic<bool> &interrupt) override
        EXCLUSIVE_LOCKS_REQUIRED(g_msgproc_mutex);
    bool ProcessMessages(const Config &config, CNode *pfrom,
                         std::atomic<bool> &interrupt) override
        EXCLUSIVE_LOCKS_REQUIRED(!m_recent_rejects_mutex, !cs_txrequest, !m_peer_mutex,
                                 !m_recent_confirmed_transactions_mutex,
                                 !m_most_recent_block_mutex, !cs_proofrequest,
                                 !m_headers_presync_mutex,
                                 !m_tx_admission_done_mutex, g_msgproc_mutex);
    bool SendMessages(const Config &config, CNode *pto) override
        EXCLUSIVE_LOCKS_REQUIRED(!m_recent_rejects_mutex, !cs_txrequest, !m_peer_mutex,
                                 !m_recent_confirmed_transactions_mutex,
                                 !m_most_recent_block_mutex, !cs_proofrequest,
                                 g_msgproc_mutex);

    lotus::v2::net::V2PeerProtocolHandler *GetV2ProtocolHandler() override {
        return &m_v2_protocol_handler;
    }
    void FilterFetchableTxs(NodeId peer_id,
                            std::vector<CTransactionRef> &txs) const override
        EXCLUSIVE_LOCKS_REQUIRED(!m_peer_mutex);
    /**
     * The mempool sequence below which peer_id may fetch transactions
     * (0, nothing, without transaction relay)
     */
    uint64_t FetchableSequence(NodeId peer_id) const
        EXCLUSIVE_LOCKS_REQUIRED(!m_peer_mutex);
    void MarkPeerKnownTx(NodeId peer_id, const TxId &txid) override
        EXCLUSIVE_LOCKS_REQUIRED(!cs_txrequest, !m_peer_mutex);
    void MarkPeerKnownTxBatch(NodeId peer_id,
                              std::span<const CTransactionRef> txs) override
        EXCLUSIVE_LOCKS_REQUIRED(!cs_txrequest, !m_peer_mutex);

    /** Implement PeerManager */
    void StartScheduledTasks(CScheduler &scheduler) override;
    void StopTxAdmission() override
        EXCLUSIVE_LOCKS_REQUIRED(!m_tx_admission_done_mutex, !g_msgproc_mutex);
    ~PeerManagerImpl() override
        EXCLUSIVE_LOCKS_REQUIRED(!m_tx_admission_done_mutex, !g_msgproc_mutex) {
        StopTxAdmission();
    }
    void CheckForStaleTipAndEvictPeers() override;
    std::optional<std::string>
    FetchBlock(const Config &config, NodeId peer_id,
               const CBlockIndex &block_index) override;
    bool GetNodeStateStats(NodeId nodeid, CNodeStateStats &stats) const override
        EXCLUSIVE_LOCKS_REQUIRED(!m_peer_mutex);
    bool IgnoresIncomingTxs() override { return m_opts.ignore_incoming_txs; }
    void SendPings() override EXCLUSIVE_LOCKS_REQUIRED(!m_peer_mutex);
    void RelayTransaction(const TxId &txid) override
        EXCLUSIVE_LOCKS_REQUIRED(!m_peer_mutex);
    size_t RelayStalled(std::span<const TxId> txids) override
        EXCLUSIVE_LOCKS_REQUIRED(!m_peer_mutex);
    uint64_t RelayPeersReady() const override { return m_relay_peers_ready.load(); }
    std::atomic<uint64_t> m_relay_peers_ready{0};
    void RelayTransactionBatch(
        std::span<const CTransactionRef> txs,
        std::optional<bool> is_local = std::nullopt) override
        EXCLUSIVE_LOCKS_REQUIRED(!m_peer_mutex);
    void RelayProof(const avalanche::ProofId &proofid) override
        EXCLUSIVE_LOCKS_REQUIRED(!m_peer_mutex);
    void SetBestHeight(int height) override { m_best_height = height; };
    size_t GetTxRelayIndexSizeForTest() const override {
        return m_txrelay_index.Size();
    }
    RelayInventoryWork GetRelayInventoryWorkForTest() const override
        EXCLUSIVE_LOCKS_REQUIRED(g_msgproc_mutex) {
        return m_relay_inventory_work;
    }
    void UnitTestSetStalledTx(NodeId peer_id, const TxId &txid,
                              bool stalled) override
        EXCLUSIVE_LOCKS_REQUIRED(g_msgproc_mutex, !m_peer_mutex) {
        const auto peer = Assert(GetPeerRef(peer_id));
        auto *relay = Assert(peer->GetTxRelay());
        LOCK(relay->m_tx_inventory_mutex);
        if (stalled) {
            relay->m_avalanche_stalled_txids.insert(
                {txid, GetTime<std::chrono::seconds>()});
        } else {
            relay->m_avalanche_stalled_txids.erase(txid);
        }
    }
    void UnitTestRecordPeerKnownBlock(NodeId peer_id,
                                      const BlockHash &hash) override {
        m_v2_protocol_handler.RecordPeerKnownBlock(peer_id, hash);
    }
    void UnitTestMisbehaving(NodeId peer_id) override
        EXCLUSIVE_LOCKS_REQUIRED(!m_peer_mutex) {
        Misbehaving(*Assert(GetPeerRef(peer_id)), "");
    }
    void ProcessMessage(const Config &config, CNode &pfrom,
                        const std::string &msg_type, DataStream &vRecv,
                        const std::chrono::microseconds time_received,
                        const std::atomic<bool> &interruptMsgProc) override
        EXCLUSIVE_LOCKS_REQUIRED(!m_recent_rejects_mutex, !cs_txrequest, !m_peer_mutex,
                                 !m_recent_confirmed_transactions_mutex,
                                 !m_most_recent_block_mutex, !cs_proofrequest,
                                 !m_headers_presync_mutex, g_msgproc_mutex);
    void UpdateLastBlockAnnounceTime(NodeId node,
                                     int64_t time_in_seconds) override;
    bool HeaderWorkTooLow(const CBlockHeader &header) override
        EXCLUSIVE_LOCKS_REQUIRED(!cs_main) {
        LOCK(cs_main);
        const CBlockIndex *prev{
            m_chainman.m_blockman.LookupBlockIndex(header.hashPrevBlock)};
        return prev && prev->nChainWork + CalculateClaimedHeadersWork({header}) <
                           GetAntiDoSWorkThreshold();
    }
    void DiscouragePeer(NodeId peer_id,
                        const std::string &reason = "") override
        EXCLUSIVE_LOCKS_REQUIRED(!m_peer_mutex) {
        if (PeerRef peer = GetPeerRef(peer_id)) {
            Misbehaving(*peer, reason);
        }
    }

private:
    /**
     * Consider evicting an outbound peer based on the amount of time they've
     * been behind our tip.
     */
    void ConsiderEviction(CNode &pto, Peer &peer,
                          std::chrono::seconds time_in_seconds)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main, g_msgproc_mutex);

    /**
     * If we have extra outbound peers, try to disconnect the one with the
     * oldest block announcement.
     */
    void EvictExtraOutboundPeers(std::chrono::seconds now)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /**
     * Retrieve unbroadcast transactions from the mempool and reattempt
     * sending to peers
     */
    void ReattemptInitialBroadcast(CScheduler &scheduler)
        EXCLUSIVE_LOCKS_REQUIRED(!m_peer_mutex);

    /**
     * Update the avalanche statistics for all the nodes
     */
    void UpdateAvalancheStatistics() const;

    /**
     * Process periodic avalanche network messaging and cleanups.
     */
    void AvalanchePeriodicNetworking(CScheduler &scheduler) const;

    /**
     * Get a shared pointer to the Peer object.
     * May return an empty shared_ptr if the Peer object can't be found.
     */
    PeerRef GetPeerRef(NodeId id) const EXCLUSIVE_LOCKS_REQUIRED(!m_peer_mutex);

    /**
     * Get a shared pointer to the Peer object and remove it from m_peer_map.
     * May return an empty shared_ptr if the Peer object can't be found.
     */
    PeerRef RemovePeer(NodeId id) EXCLUSIVE_LOCKS_REQUIRED(!m_peer_mutex);

    /**
     * Mark a peer as misbehaving, which will cause it to be disconnected and
     * its address discouraged.
     */
    void Misbehaving(Peer &peer, const std::string &message);
    /** As above, with the metrics' reason class given (else classified) */
    void Misbehaving(Peer &peer, node::MisbehaviorReason reason,
                     const std::string &message);

    /**
     * Potentially mark a node discouraged based on the contents of a
     * BlockValidationState object
     *
     * @param[in] via_compact_block this bool is passed in because
     * net_processing should punish peers differently depending on whether the
     * data was provided in a compact block message or not. If the compact block
     * had a valid header, but contained invalid txs, the peer should not be
     * punished. See BIP 152.
     */
    void MaybePunishNodeForBlock(NodeId nodeid,
                                 const BlockValidationState &state,
                                 bool via_compact_block,
                                 const std::string &message = "")
        EXCLUSIVE_LOCKS_REQUIRED(!m_peer_mutex);

    /**
     * Potentially disconnect and discourage a node based on the contents of a
     * TxValidationState object
     */
    void MaybePunishNodeForTx(NodeId nodeid, const TxValidationState &state,
                              const std::string &message = "")
        EXCLUSIVE_LOCKS_REQUIRED(!m_peer_mutex);

    /**
     * Maybe disconnect a peer and discourage future connections from its
     * address.
     *
     * @param[in]   pnode     The node to check.
     * @param[in]   peer      The peer object to check.
     * @return                True if the peer was marked for disconnection in
     * this function
     */
    bool MaybeDiscourageAndDisconnect(CNode &pnode, Peer &peer);

    /**
     * Handle a transaction whose result was not
     * MempoolAcceptResult::ResultType::VALID.
     *
     * @param[in] maybe_add_extra_compact_tx Whether this tx should be added to
     *                                       vExtraTxnForCompact. Set to false
     *                                       if the tx has already been rejected
     *                                       before, e.g. is an orphan, to avoid
     *                                       adding duplicate entries.
     *
     * Updates m_txrequest, m_recent_rejects,
     * m_recent_rejects_package_reconsiderable, m_orphanage and
     * vExtraTxnForCompact.
     */
    void ProcessInvalidTx(NodeId nodeid, const CTransactionRef &tx,
                          const TxValidationState &result,
                          bool maybe_add_extra_compact_tx)
        EXCLUSIVE_LOCKS_REQUIRED(!m_recent_rejects_mutex, !cs_txrequest, !m_peer_mutex, g_msgproc_mutex, cs_main);

    struct PackageToValidate {
        const Package m_txns;
        const std::vector<NodeId> m_senders;
        /** Construct a 1-parent-1-child package. */
        explicit PackageToValidate(const CTransactionRef &parent,
                                   const CTransactionRef &child,
                                   NodeId parent_sender, NodeId child_sender)
            : m_txns{parent, child}, m_senders{parent_sender, child_sender} {}

        std::string ToString() const {
            Assume(m_txns.size() == 2);
            return strprintf(
                "parent %s (sender=%d) + child %s (sender=%d)",
                m_txns.front()->GetId().ToString(), m_senders.front(),
                m_txns.back()->GetId().ToString(), m_senders.back());
        }
    };

    /**
     * Handle the results of package validation: calls ProcessValidTx and
     * ProcessInvalidTx for individual transactions, and caches rejection for
     * the package as a group.
     */
    void ProcessPackageResult(const PackageToValidate &package_to_validate,
                              const PackageMempoolAcceptResult &package_result)
        EXCLUSIVE_LOCKS_REQUIRED(!m_recent_rejects_mutex, !cs_txrequest, !m_peer_mutex, g_msgproc_mutex, cs_main);

    /**
     * Look for a child of this transaction in the orphanage to form a
     * 1-parent-1-child package, skipping any combinations that have already
     * been tried. Return the resulting package along with the senders of its
     * respective transactions, or std::nullopt if no package is found.
     */
    std::optional<PackageToValidate> Find1P1CPackage(const CTransactionRef &ptx,
                                                     NodeId nodeid)
        EXCLUSIVE_LOCKS_REQUIRED(!m_recent_rejects_mutex, !m_peer_mutex,
                                 g_msgproc_mutex, cs_main);

    /**
     * Queue the orphans spending tx for reconsideration, and remove tx from
     * the orphanage. Call when tx enters the mempool.
     */
    void ReconsiderOrphansSpending(const CTransaction &tx);

    /**
     * Handle a transaction whose result was
     * MempoolAcceptResult::ResultType::VALID. Updates m_txrequest and
     * m_orphanage. Also queues the tx for relay (or appends to relay_batch).
     */
    void ProcessValidTx(NodeId nodeid, const CTransactionRef &tx,
                        std::vector<CTransactionRef> *relay_batch = nullptr)
        EXCLUSIVE_LOCKS_REQUIRED(!m_peer_mutex, g_msgproc_mutex, !cs_txrequest);

    void ProcessSingleTx(CNode &pfrom, Peer &peer, const CTransactionRef &ptx,
                         const PrecomputedAdmissionChecks *precomputed = nullptr,
                         bool measure_lock = true,
                         std::vector<CTransactionRef> *relay_batch = nullptr)
        EXCLUSIVE_LOCKS_REQUIRED(!m_recent_rejects_mutex, !cs_txrequest, !m_peer_mutex,
                                 !m_recent_confirmed_transactions_mutex,
                                 g_msgproc_mutex);

    /**
     * Parallel admission (-parallelmempool).
     *
     * The message thread does what serial handling of a TX message does
     * before mempool admission (PrepareTxAdmission) and queues the
     * transaction; the admission thread admits batches with
     * AcceptToMemoryPoolStaged (scripts verified outside cs_main); the
     * message thread then handles each verdict exactly as serial handling
     * does after admission (FinishTxAdmission), in commit order.
     *
     * Ordering: a peer's other messages wait until its pending transactions
     * have verdicts; a transaction whose earlier copy is still in admission
     * waits for that copy's verdict. Memory: the queue is bounded per peer
     * and in total; a peer is not read from while it has no room.
     */
    struct TxAdmissionSender {
        //! Keeps the CNode alive (not deleted) until the verdict is handled.
        CNode &node;
        const PeerRef peer;
        TxAdmissionSender(CNode &n, PeerRef p)
            : node{*n.AddRef()}, peer{std::move(p)} {}
        ~TxAdmissionSender() { node.Release(); }
        TxAdmissionSender(const TxAdmissionSender &) = delete;
        TxAdmissionSender &operator=(const TxAdmissionSender &) = delete;
    };
    struct TxAdmissionDone {
        enum class Kind {
            //! Admitted (or rejected) by the admission thread.
            RESULT,
            //! Already had it at commit time: handle the message again now.
            REPLAY,
            //! Not admitted: its sender was disconnecting.
            DROPPED,
        };
        Kind kind;
        std::shared_ptr<TxAdmissionSender> sender;
        CTransactionRef tx;
        std::optional<MempoolAcceptResult> result;
    };

    std::unique_ptr<node::TxAdmissionQueue> m_tx_admission_queue;
    node::TxAdmissionRetainedBudget m_tx_admission_retained_budget{64U << 20};
    std::thread m_tx_admission_thread;
    std::atomic<bool> m_tx_admission_running{false};
    Mutex m_tx_admission_done_mutex;
    /** Verdicts in commit order, for the message thread. */
    std::deque<TxAdmissionDone>
        m_tx_admission_done GUARDED_BY(m_tx_admission_done_mutex);
    /** Transactions queued for or in admission, by txid. */
    struct InflightAdmission {
        //! Short-ID request keys registered for this transaction when it was
        //! queued. Erasing these exact keys, not those of the epochs current
        //! at the verdict, leaves nothing behind across an epoch rotation.
        std::array<TxId, 2> short_id_keys;
        size_t short_id_key_count{0};
    };
    std::unordered_map<TxId, InflightAdmission, SaltedTxIdHasher>
        m_tx_admission_inflight GUARDED_BY(g_msgproc_mutex);
    struct InflightShortId {
        TxId txid;
        //! Transactions sharing this key: a ground collision keeps the entry
        //! until the last of them has its verdict.
        uint32_t refs{0};
    };
    /**
     * Short-ID request keys of the transactions in m_tx_admission_inflight.
     * While a key is here no peer is asked for that body, but announcements
     * of it stay registered in m_txrequest so that another announcer can be
     * asked if the body in flight does not get into the mempool.
     */
    std::unordered_map<TxId, InflightShortId, SaltedTxIdHasher>
        m_tx_admission_inflight_shortids GUARDED_BY(g_msgproc_mutex);

    void ThreadTxAdmission()
        EXCLUSIVE_LOCKS_REQUIRED(!m_tx_admission_done_mutex,
                                 !m_recent_confirmed_transactions_mutex);
    /**
     * Prepare and queue a received transaction. Returns false if it has to
     * wait (earlier copy in admission, or no room); the caller holds it.
     */
    bool QueueTxForAdmission(CNode &pfrom, const PeerRef &peer,
                             const CTransactionRef &ptx, bool count_full,
                             bool notify = true)
        EXCLUSIVE_LOCKS_REQUIRED(!m_recent_rejects_mutex, !cs_txrequest, !m_peer_mutex,
                                 !m_recent_confirmed_transactions_mutex,
                                 g_msgproc_mutex);
    /** Handle verdicts from the admission thread. Returns whether any. */
    bool ProcessTxAdmissionDone()
        EXCLUSIVE_LOCKS_REQUIRED(!m_peer_mutex,
                                 !m_recent_confirmed_transactions_mutex,
                                 !m_tx_admission_done_mutex, g_msgproc_mutex);
    /**
     * The part of handling a received transaction that comes before mempool
     * admission: request bookkeeping, and the already-have handling (force
     * relay, reconsiderable 1p1c packages). Returns whether the transaction
     * should be submitted to the mempool.
     */
    bool PrepareTxAdmission(CNode &pfrom, const CTransactionRef &ptx)
        EXCLUSIVE_LOCKS_REQUIRED(!m_recent_rejects_mutex, !cs_txrequest, !m_peer_mutex,
                                 !m_recent_confirmed_transactions_mutex,
                                 g_msgproc_mutex);
    /**
     * The part of handling a received transaction that comes after mempool
     * admission: relay, orphans, reject filters, conflicting pool, package
     * reconsideration and misbehavior, all driven by `result`.
     */
    /**
     * @param[in] reconsidered  The verdict is from admitting the transaction
     *                          again because its missing inputs had become
     *                          available; do not admit it again.
     */
    void FinishTxAdmission(CNode &pfrom, Peer &peer, const CTransactionRef &ptx,
                           const MempoolAcceptResult &result,
                           std::vector<CTransactionRef> *relay_batch = nullptr,
                           bool reconsidered = false)
        EXCLUSIVE_LOCKS_REQUIRED(!m_recent_rejects_mutex, !cs_txrequest, !m_peer_mutex,
                                 !m_recent_confirmed_transactions_mutex,
                                 g_msgproc_mutex, cs_main);
    /** Whether every input of tx is now in the mempool or the coins tip. */
    bool InputsAvailable(const CTransaction &tx)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    void ProcessTxBatch(CNode &pfrom, Peer &peer,
                        const std::vector<CTransactionRef> &ptxs)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_txrequest, !m_recent_rejects_mutex, !m_peer_mutex,
                                 !m_recent_confirmed_transactions_mutex,
                                 g_msgproc_mutex);
    struct PreverifiedAvaSignature {
        CPubKey pubkey;
        uint256 hash;
        SchnorrSig signature;
    };
    std::map<NodeId, PreverifiedAvaSignature> m_preverified_ava_signatures
        GUARDED_BY(g_msgproc_mutex);
    std::optional<avalanche::Response>
        m_preverified_ava_response GUARDED_BY(g_msgproc_mutex);
    void ProcessAvaResponseBatch(const Config &config, CNode &pfrom, Peer &peer,
                                 std::vector<CNetMessage> &ava_batch,
                                 const std::atomic<bool> &interruptMsgProc)
        EXCLUSIVE_LOCKS_REQUIRED(!m_recent_rejects_mutex, !cs_txrequest, !m_peer_mutex,
                                 !m_recent_confirmed_transactions_mutex,
                                 !m_most_recent_block_mutex, !cs_proofrequest,
                                 !m_headers_presync_mutex, g_msgproc_mutex);

    /**
     * Reconsider orphan transactions after a parent has been accepted to the
     * mempool.
     *
     * @peer[in]  peer     The peer whose orphan transactions we will
     *                     reconsider. Generally only one orphan will be
     *                     reconsidered on each call of this function. If an
     *                     accepted orphan has orphaned children, those will
     *                     need to be reconsidered, creating more work, possibly
     *                     for other peers.
     * @return             True if meaningful work was done (an orphan was
     *                     accepted/rejected).
     *                     If no meaningful work was done, then the work set for
     *                     this peer will be empty.
     */
    bool ProcessOrphanTx(const Config &config, Peer &peer)
        EXCLUSIVE_LOCKS_REQUIRED(!m_recent_rejects_mutex, !cs_txrequest, !m_peer_mutex, g_msgproc_mutex);

    /**
     * Process a single headers message from a peer.
     *
     * @param[in]   pfrom     CNode of the peer
     * @param[in]   peer      The peer sending us the headers
     * @param[in]   headers   The headers received. Note that this may be
     *                        modified within ProcessHeadersMessage.
     * @param[in]   via_compact_block   Whether this header came in via compact
     *                                  block handling.
     */
    void ProcessHeadersMessage(const Config &config, CNode &pfrom, Peer &peer,
                               std::vector<CBlockHeader> &&headers,
                               bool via_compact_block)
        EXCLUSIVE_LOCKS_REQUIRED(!m_peer_mutex, !m_headers_presync_mutex,
                                 g_msgproc_mutex);

    // Various helpers for headers processing, invoked by
    // ProcessHeadersMessage()
    /**
     * Return true if headers are continuous and have valid proof-of-work
     * (DoS points assigned on failure)
     */
    bool CheckHeadersPoW(const std::vector<CBlockHeader> &headers,
                         const Consensus::Params &consensusParams, Peer &peer);
    /** Calculate an anti-DoS work threshold for headers chains */
    arith_uint256 GetAntiDoSWorkThreshold();
    /**
     * Deal with state tracking and headers sync for peers that send
     * non-connecting headers (this can happen due to BIP 130 headers
     * announcements for blocks interacting with the 2hr
     * (MAX_FUTURE_BLOCK_TIME) rule).
     */
    void HandleUnconnectingHeaders(CNode &pfrom, Peer &peer,
                                   const std::vector<CBlockHeader> &headers)
        EXCLUSIVE_LOCKS_REQUIRED(g_msgproc_mutex);
    /** Return true if the headers connect to each other, false otherwise */
    bool
    CheckHeadersAreContinuous(const std::vector<CBlockHeader> &headers) const;
    /**
     * Try to continue a low-work headers sync that has already begun.
     * Assumes the caller has already verified the headers connect, and has
     * checked that each header satisfies the proof-of-work target included in
     * the header.
     *  @param[in]  peer                            The peer we're syncing with.
     *  @param[in]  pfrom                           CNode of the peer
     *  @param[in,out] headers                      The headers to be processed.
     *  @return     True if the passed in headers were successfully processed
     *              as the continuation of a low-work headers sync in progress;
     *              false otherwise.
     *              If false, the passed in headers will be returned back to
     *              the caller.
     *              If true, the returned headers may be empty, indicating
     *              there is no more work for the caller to do; or the headers
     *              may be populated with entries that have passed anti-DoS
     *              checks (and therefore may be validated for block index
     *              acceptance by the caller).
     */
    bool IsContinuationOfLowWorkHeadersSync(Peer &peer, CNode &pfrom,
                                            std::vector<CBlockHeader> &headers)
        EXCLUSIVE_LOCKS_REQUIRED(peer.m_headers_sync_mutex,
                                 !m_headers_presync_mutex, g_msgproc_mutex);
    /**
     * Check work on a headers chain to be processed, and if insufficient,
     * initiate our anti-DoS headers sync mechanism.
     *
     * @param[in]   peer                The peer whose headers we're processing.
     * @param[in]   pfrom               CNode of the peer
     * @param[in]   chain_start_header  Where these headers connect in our
     *                                  index.
     * @param[in,out]   headers             The headers to be processed.
     *
     * @return      True if chain was low work (headers will be empty after
     *              calling); false otherwise.
     */
    bool TryLowWorkHeadersSync(Peer &peer, CNode &pfrom,
                               const CBlockIndex *chain_start_header,
                               std::vector<CBlockHeader> &headers)
        EXCLUSIVE_LOCKS_REQUIRED(!peer.m_headers_sync_mutex, !m_peer_mutex,
                                 !m_headers_presync_mutex, g_msgproc_mutex);

    /**
     * Return true if the given header is an ancestor of
     * m_chainman.m_best_header or our current tip
     */
    bool IsAncestorOfBestHeaderOrTip(const CBlockIndex *header)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /**
     * Request further headers from this peer with a given locator.
     * We don't issue a getheaders message if we have a recent one outstanding.
     * This returns true if a getheaders is actually sent, and false otherwise.
     */
    bool MaybeSendGetHeaders(CNode &pfrom, const CBlockLocator &locator,
                             Peer &peer)
        EXCLUSIVE_LOCKS_REQUIRED(g_msgproc_mutex);
    /**
     * Potentially fetch blocks from this peer upon receipt of new headers tip
     */
    void HeadersDirectFetchBlocks(const Config &config, CNode &pfrom,
                                  const CBlockIndex &last_header);
    /** Update peer state based on received headers message */
    void UpdatePeerStateForReceivedHeaders(CNode &pfrom, Peer &peer,
                                           const CBlockIndex &last_header,
                                           bool received_new_header,
                                           bool may_have_more_headers)
        EXCLUSIVE_LOCKS_REQUIRED(g_msgproc_mutex);

    void SendBlockTransactions(CNode &pfrom, Peer &peer, const CBlock &block,
                               const BlockTransactionsRequest &req);

    /**
     * Register with InvRequestTracker that a TX INV has been received from a
     * peer. The announcement parameters are decided in PeerManager and then
     * passed to InvRequestTracker.
     */
    void AddTxAnnouncement(const CNode &node, const TxId &txid,
                           std::chrono::microseconds current_time)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_txrequest, !m_peer_mutex) {
        const bool preferred = isPreferredDownloadPeer(node);
        LOCK(cs_txrequest);
        AddTxAnnouncement(node, txid, current_time, TX_REQUEST_PARAMS,
                          preferred);
    }
    void AddTxAnnouncement(const CNode &node, const TxId &txid,
                           std::chrono::microseconds current_time,
                           const DataRequestParameters &params, bool preferred)
        EXCLUSIVE_LOCKS_REQUIRED(cs_txrequest);

    /**
     * Register with InvRequestTracker that a PROOF INV has been received from a
     * peer. The announcement parameters are decided in PeerManager and then
     * passed to InvRequestTracker.
     */
    void
    AddProofAnnouncement(const CNode &node, const avalanche::ProofId &proofid,
                         std::chrono::microseconds current_time, bool preferred)
        EXCLUSIVE_LOCKS_REQUIRED(cs_proofrequest);

    /** Send a message to a peer */
    void PushMessage(CNode &node, CSerializedNetMsg &&msg) const {
        m_connman.PushMessage(&node, std::move(msg));
    }
    template <typename... Args>
    void MakeAndPushMessage(CNode &node, std::string msg_type,
                            Args &&...args) const {
        m_connman.PushMessage(&node, NetMsg::Make(std::move(msg_type),
                                                  std::forward<Args>(args)...));
    }

    /** Send a version message to a peer */
    void PushNodeVersion(const Config &config, CNode &pnode, const Peer &peer);

    /**
     * Send a ping message every PING_INTERVAL or if requested via RPC. May mark
     * the peer to be disconnected if a ping has timed out.
     * We use mockable time for ping timeouts, so setmocktime may cause pings
     * to time out.
     */
    void MaybeSendPing(CNode &node_to, Peer &peer,
                       std::chrono::microseconds now);

    /** Send `addr` messages on a regular schedule. */
    void MaybeSendAddr(CNode &node, Peer &peer,
                       std::chrono::microseconds current_time)
        EXCLUSIVE_LOCKS_REQUIRED(g_msgproc_mutex);

    /**
     * Send a single `sendheaders` message, after we have completed headers
     * sync with a peer.
     */
    void MaybeSendSendHeaders(CNode &node, Peer &peer)
        EXCLUSIVE_LOCKS_REQUIRED(g_msgproc_mutex);

    /** Send `feefilter` message. */
    void MaybeSendFeefilter(CNode &node, Peer &peer,
                            std::chrono::microseconds current_time)
        EXCLUSIVE_LOCKS_REQUIRED(g_msgproc_mutex);

    /**
     * Relay (gossip) an address to a few randomly chosen nodes.
     *
     * @param[in] originator   The id of the peer that sent us the address. We
     *                         don't want to relay it back.
     * @param[in] addr         Address to relay.
     * @param[in] fReachable   Whether the address' network is reachable. We
     *                         relay unreachable addresses less.
     */
    void RelayAddress(NodeId originator, const CAddress &addr, bool fReachable)
        EXCLUSIVE_LOCKS_REQUIRED(!m_peer_mutex, g_msgproc_mutex);

    FastRandomContext m_rng GUARDED_BY(NetEventsInterface::g_msgproc_mutex);

    FeeFilterRounder
        m_fee_filter_rounder GUARDED_BY(NetEventsInterface::g_msgproc_mutex);

    const CChainParams &m_chainparams;
    CConnman &m_connman;
    AddrMan &m_addrman;
    /**
     * Pointer to this node's banman. May be nullptr - check existence before
     * dereferencing.
     */
    BanMan *const m_banman;
    ChainstateManager &m_chainman;
    CTxMemPool &m_mempool;
    avalanche::Processor *const m_avalanche;
    Mutex cs_txrequest;
    InvRequestTracker<TxId> m_txrequest GUARDED_BY(cs_txrequest);
    size_t TxRequestSize() const noexcept NO_THREAD_SAFETY_ANALYSIS {
        return m_txrequest.Size();
    }

    Mutex cs_proofrequest;
    InvRequestTracker<avalanche::ProofId>
        m_proofrequest GUARDED_BY(cs_proofrequest);

    /** The height of the best chain */
    std::atomic<int> m_best_height{-1};

    /** Next time to check for stale tip */
    std::chrono::seconds m_stale_tip_check_time GUARDED_BY(cs_main){0s};

    const Options m_opts;

    //! Messages processed, to sample their handling time for metrics. Only
    //! touched by ProcessMessages (the message handler thread).
    uint32_t m_metrics_message_count{0};

    bool RejectIncomingTxs(const CNode &peer) const;

    /**
     * Whether we've completed initial sync yet, for determining when to turn
     * on extra block-relay-only peers.
     */
    bool m_initial_sync_finished GUARDED_BY(cs_main){false};

    /**
     * Protects m_peer_map. This mutex must not be locked while holding a lock
     * on any of the mutexes inside a Peer object.
     */
    mutable Mutex m_peer_mutex;
    /**
     * Map of all Peer objects, keyed by peer id. This map is protected
     * by the m_peer_mutex. Once a shared pointer reference is
     * taken, the lock may be released. Individual fields are protected by
     * their own locks.
     */
    std::map<NodeId, PeerRef> m_peer_map GUARDED_BY(m_peer_mutex);

    /** Map maintaining per-node state. */
    std::map<NodeId, CNodeState> m_node_states GUARDED_BY(cs_main);

    /**
     * Get a pointer to a const CNodeState, used when not mutating the
     * CNodeState object.
     */
    const CNodeState *State(NodeId pnode) const
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    /** Get a pointer to a mutable CNodeState. */
    CNodeState *State(NodeId pnode) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    std::atomic<std::chrono::microseconds> m_next_inv_to_inbounds{0us};

    /**
     * Set when transaction inventory is waiting for a relay tick; the tick
     * task then wakes the message handler (see ScheduleRelayTick).
     */
    std::atomic<bool> m_txrelay_wake{false};

    /** Short ids of the mempool's transactions, per epoch (chain tip) */
    txrelay::TxRelayIndex m_txrelay_index;
    /**
     * Tell the Snowstorm host about a peer once it has negotiated the feature
     * and has a measured round trip, whichever comes last.
     */
    void MaybeSendSnowstormState(CNode &node, Peer &peer)
        EXCLUSIVE_LOCKS_REQUIRED(g_msgproc_mutex);
    void MaybeAnnounceSnowstormPeer(const CNode &node, Peer &peer)
        EXCLUSIVE_LOCKS_REQUIRED(g_msgproc_mutex);
    /** Features we offer in sendinvshort (txrelay::Feature) */
    uint64_t OurTxRelayFeatures() const {
        uint64_t features{0};
        if (m_opts.txrelay_shortids) {
            features |= txrelay::TXRELAY_INVSHORT;
            if (m_opts.txrecon_interval > 0ms) {
                features |= txrelay::TXRELAY_RECON;
                if (gArgs.GetBoolArg("-txreconfull", true))
                    features |= txrelay::TXRELAY_FULL_MEMPOOL;
            }
        }
        if (node::GetSnowstorm()) {
            features |= txrelay::TXRELAY_SNOWSTORM;
        }
        const bool disabled_for_test =
            Params().GetChainType() == ChainType::REGTEST &&
            gArgs.GetBoolArg("-testdisablehighbandwidthshorttx", false);
        if (!disabled_for_test &&
            (gArgs.GetBoolArg("-highbandwidthtx", false) ||
             m_opts.txrelay_push_hb)) {
            features |= txrelay::TXRELAY_HIGH_BANDWIDTH;
        }
        return features;
    }
    /** Continuous reconciliation: when the next round is due, the last
     * peer reconciled with (round robin by id) */
    std::chrono::microseconds m_next_recon GUARDED_BY(g_msgproc_mutex){0};
    NodeId m_last_recon_peer GUARDED_BY(g_msgproc_mutex){-1};
    /** Send a reconciliation summary to the next peer when one is due */
    void MaybeReconcile()
        EXCLUSIVE_LOCKS_REQUIRED(g_msgproc_mutex, !m_peer_mutex);
    /** Re-key the relay index if the chain tip changed (or on first use) */
    void UpdateRelayEpoch();
    void UpdateRelayEpochTo(const BlockHash &tip, int height);
    /** The short id announcing txid to a peer (see the note there) */
    uint64_t ShortIdFor(const Peer &peer, const TxId &txid,
                        const txrelay::EpochKey &epoch) const;
    /** Forget short-id requests that this transaction fulfils */
    void ForgetShortIdRequests(const TxId &txid) EXCLUSIVE_LOCKS_REQUIRED(!cs_txrequest);

    /**
     * Transactions waiting for the next relay tick. Appending is O(1) per
     * transaction; the fan-out is picked when the queue is drained.
     */
    struct RelayQueueEntry {
        TxId txid;
        //! Originated by this node: announce to every relay peer
        bool local;
        //! When it was queued (relay tick clock)
        std::chrono::microseconds queued;
    };
    // GlobalMutex: taken from many call paths without lock annotations.
    GlobalMutex m_relay_queue_mutex;
    std::vector<RelayQueueEntry> m_relay_queue GUARDED_BY(m_relay_queue_mutex);
    std::atomic<std::chrono::microseconds> m_next_relay_drain{0us};
    uint64_t m_relay_admission_cursor GUARDED_BY(g_msgproc_mutex){0};
    uint64_t m_relay_last_removal_seq GUARDED_BY(g_msgproc_mutex){0};
    RelayInventoryWork m_relay_inventory_work GUARDED_BY(g_msgproc_mutex);
    /**
     * Recently relayed transactions and the peers they were announced to, so
     * that a child is announced to (at least) its parent's peers.
     */
    static constexpr size_t MAX_RELAY_ROUTES{50'000};
    std::unordered_map<TxId, std::vector<NodeId>, SaltedTxIdHasher>
        m_relay_routes GUARDED_BY(g_msgproc_mutex);
    std::deque<TxId> m_relay_routes_order GUARDED_BY(g_msgproc_mutex);
    /** Per-peer announcements per tick: ceil(-txrelayratemax x tick) */
    size_t TxRelayTickBudget() const {
        const double per_tick{
            double(m_opts.txrelay_rate_max) *
            std::chrono::duration<double>(m_opts.txrelay_tick).count()};
        return std::max<size_t>(1, size_t(std::ceil(per_tick)));
    }
    /** Drain the relay queue into peers' inventory, once per tick */
    void MaybeDrainRelayQueue()
        EXCLUSIVE_LOCKS_REQUIRED(g_msgproc_mutex, !m_peer_mutex);
    void DrainRelayQueue()
        EXCLUSIVE_LOCKS_REQUIRED(g_msgproc_mutex, !m_peer_mutex);
    /** Apply only new live admissions to existing queued IDs, before selection. */
    void RefreshRelayInventoryAdmissions()
        EXCLUSIVE_LOCKS_REQUIRED(g_msgproc_mutex, !m_peer_mutex);
    /** Wake the message handler at each relay tick while inventory waits */
    void ScheduleRelayTick(CScheduler &scheduler);
    /**
     * Current time on the relay tick clock: the monotonic clock (unit tests
     * mock it with MockableSteadyClock; -mocktime does not affect it).
     */
    static std::chrono::microseconds RelayTickNow() {
        return std::chrono::duration_cast<std::chrono::microseconds>(
            MockableSteadyClock::now().time_since_epoch());
    }

    /** Number of nodes with fSyncStarted. */
    int nSyncStarted GUARDED_BY(cs_main) = 0;

    /** Hash of the last block we received via INV */
    BlockHash
        m_last_block_inv_triggering_headers_sync GUARDED_BY(g_msgproc_mutex){};

    /**
     * Sources of received blocks, saved to be able to punish them when
     * processing happens afterwards.
     * Set mapBlockSource[hash].second to false if the node should not be
     * punished if the block is invalid.
     */
    std::map<BlockHash, std::pair<NodeId, bool>>
        mapBlockSource GUARDED_BY(cs_main);

    /** Number of outbound peers with m_chain_sync.m_protect. */
    int m_outbound_peers_with_protect_from_disconnect GUARDED_BY(cs_main) = 0;

    /** Number of preferable block download peers. */
    int m_num_preferred_download_peers GUARDED_BY(cs_main){0};

    /** Stalling timeout for blocks in IBD */
    std::atomic<std::chrono::seconds> m_block_stalling_timeout{
        BLOCK_STALLING_TIMEOUT_DEFAULT};

    /**
     * Check whether we already have this txid in:
     *  - mempool
     *  - orphanage
     *  - m_recent_rejects
     *  - m_recent_rejects_package_reconsiderable (if
     *    include_reconsiderable = true)
     *  - m_recent_confirmed_transactions
     * Takes no cs_main: the admission thread calls this holding it, and the
     * message thread without it, with m_recent_rejects_mutex in between.
     *  */
    bool AlreadyHaveTx(const TxId &txid, bool include_reconsiderable)
        EXCLUSIVE_LOCKS_REQUIRED(!m_recent_confirmed_transactions_mutex,
                                 !m_recent_rejects_mutex, !cs_txrequest);

    /**
     * Guards the rejects filters, which UpdatedBlockTip resets. Nothing is
     * acquired while holding this. In particular not cs_main: the admission
     * thread takes this under cs_main.
     */
    mutable Mutex m_recent_rejects_mutex;
    std::atomic<bool> m_has_recent_rejects{false};
    std::atomic<bool> m_has_recent_rejects_reconsiderable{false};

    /**
     * Filter for transactions that were recently rejected by the mempool.
     * These are not rerequested until the chain tip changes, at which point
     * the entire filter is reset.
     *
     * Without this filter we'd be re-requesting txs from each of our peers,
     * increasing bandwidth consumption considerably. For instance, with 100
     * peers, half of which relay a tx we don't accept, that might be a 50x
     * bandwidth increase. A flooding attacker attempting to roll-over the
     * filter using minimum-sized, 60byte, transactions might manage to send
     * 1000/sec if we have fast peers, so we pick 120,000 to give our peers a
     * two minute window to send invs to us.
     *
     * Decreasing the false positive rate is fairly cheap, so we pick one in a
     * million to make it highly unlikely for users to have issues with this
     * filter.
     *
     * Memory used: 1.3 MB
     */
    CRollingBloomFilter m_recent_rejects GUARDED_BY(m_recent_rejects_mutex){
        120'000, 0.000'001};

    /**
     * Filter for:
     * (1) txids of transactions that were recently rejected by the mempool but
     * are eligible for reconsideration if submitted with other transactions.
     * (2) packages (see GetPackageHash) we have already rejected before and
     * should not retry.
     *
     * Similar to m_recent_rejects, this filter is used to save bandwidth when
     * e.g. all of our peers have larger mempools and thus lower minimum
     * feerates than us.
     *
     * When a transaction's error is
     * TxValidationResult::TX_PACKAGE_RECONSIDERABLE (in a package or by
     * itself), add its txid to this filter. When a package fails for any
     * reason, add the combined hash to this filter.
     *
     * Upon receiving an announcement for a transaction, if it exists in this
     * filter, do not download the txdata. When considering packages, if it
     * exists in this filter, drop it.
     *
     * Reset this filter when the chain tip changes.
     *
     * Parameters are picked to be the same as m_recent_rejects, with the same
     * rationale.
     */
    CRollingBloomFilter m_recent_rejects_package_reconsiderable
        GUARDED_BY(m_recent_rejects_mutex){120'000, 0.000'001};

    /**
     * Filter for transactions that have been recently confirmed.
     * We use this to avoid requesting transactions that have already been
     * confirmed.
     */
    mutable Mutex m_recent_confirmed_transactions_mutex;
    std::atomic<bool> m_has_recent_confirmed_transactions{false};
    CRollingBloomFilter m_recent_confirmed_transactions
        GUARDED_BY(m_recent_confirmed_transactions_mutex){24'000, 0.000'001};

    /**
     * For sending `inv`s to inbound peers, we use a single (exponentially
     * distributed) timer for all peers. If we used a separate timer for each
     * peer, a spy node could make multiple inbound connections to us to
     * accurately determine when we received the transaction (and potentially
     * determine the transaction's origin).
     */
    std::chrono::microseconds
    NextInvToInbounds(std::chrono::microseconds now,
                      std::chrono::milliseconds average_interval)
        EXCLUSIVE_LOCKS_REQUIRED(g_msgproc_mutex);

    lotus::v2::net::V2PeerProtocolHandler m_v2_protocol_handler;
    lotus::v2::net::fullrecon::Manager m_full_recon;
    // Earliest useful continuation across peers; consumed by the existing
    // relay scheduler, rather than adding an unbounded queue of peer timers.
    std::atomic<int64_t> m_full_recon_wake{std::numeric_limits<int64_t>::max()};

    //! Serialized block messages served recently (-blockmessagecache)
    BlockMessageCache m_block_messages;
    /** Send a cached block message (a copy of its bytes, checksum known) */
    void PushBlockMessage(CNode &node, const BlockMessageCache::Message &msg);
    /**
     * Send a block message from its serialized payload, keeping it for the
     * next peers if it is large enough.
     */
    void PushBlockMessage(CNode &node, const BlockHash &hash,
                          std::vector<uint8_t> &&payload);

    // All of the following cache a recent block, and are protected by
    // m_most_recent_block_mutex
    mutable Mutex m_most_recent_block_mutex;
    std::shared_ptr<const CBlock>
        m_most_recent_block GUARDED_BY(m_most_recent_block_mutex);
    std::shared_ptr<const CBlockHeaderAndShortTxIDs>
        m_most_recent_compact_block GUARDED_BY(m_most_recent_block_mutex);
    BlockHash m_most_recent_block_hash GUARDED_BY(m_most_recent_block_mutex);
    std::unique_ptr<const std::map<TxId, CTransactionRef>>
        m_most_recent_block_txs GUARDED_BY(m_most_recent_block_mutex);

    // Data about the low-work headers synchronization, aggregated from all
    // peers' HeadersSyncStates.
    /** Mutex guarding the other m_headers_presync_* variables. */
    Mutex m_headers_presync_mutex;
    /**
     * A type to represent statistics about a peer's low-work headers sync.
     *
     * - The first field is the total verified amount of work in that
     *   synchronization.
     * - The second is:
     *   - nullopt: the sync is in REDOWNLOAD phase (phase 2).
     *   - {height, timestamp}: the sync has the specified tip height and block
     *     timestamp (phase 1).
     */
    using HeadersPresyncStats =
        std::pair<arith_uint256, std::optional<std::pair<int64_t, uint32_t>>>;
    /** Statistics for all peers in low-work headers sync. */
    std::map<NodeId, HeadersPresyncStats>
        m_headers_presync_stats GUARDED_BY(m_headers_presync_mutex){};
    /** The peer with the most-work entry in m_headers_presync_stats. */
    NodeId m_headers_presync_bestpeer GUARDED_BY(m_headers_presync_mutex){-1};
    /** The m_headers_presync_stats improved, and needs signalling. */
    std::atomic_bool m_headers_presync_should_signal{false};

    /**
     * Height of the highest block announced using BIP 152 high-bandwidth mode.
     */
    int m_highest_fast_announce GUARDED_BY(::cs_main){0};

    /** Have we requested this block from a peer */
    bool IsBlockRequested(const BlockHash &hash)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /** Have we requested this block from an outbound peer */
    bool IsBlockRequestedFromOutbound(const BlockHash &hash)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /**
     * Remove this block from our tracked requested blocks. Called if:
     *  - the block has been received from a peer
     *  - the request for the block has timed out
     * If "from_peer" is specified, then only remove the block if it is in
     * flight from that peer (to avoid one peer's network traffic from
     * affecting another's state).
     */
    void RemoveBlockRequest(const BlockHash &hash,
                            std::optional<NodeId> from_peer)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /**
     * Mark a block as in flight
     * Returns false, still setting pit, if the block was already in flight from
     * the same peer pit will only be valid as long as the same cs_main lock is
     * being held
     */
    bool BlockRequested(const Config &config, NodeId nodeid,
                        const CBlockIndex &block,
                        std::list<QueuedBlock>::iterator **pit = nullptr)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    bool TipMayBeStale() EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /**
     * Update pindexLastCommonBlock and add not-in-flight missing successors to
     * vBlocks, until it has at most count entries.
     */
    void FindNextBlocksToDownload(const Peer &peer, unsigned int count,
                                  std::vector<const CBlockIndex *> &vBlocks,
                                  NodeId &nodeStaller)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /** Request blocks for the background chainstate, if one is in use. */
    void TryDownloadingHistoricalBlocks(
        const Peer &peer, unsigned int count,
        std::vector<const CBlockIndex *> &vBlocks, const CBlockIndex *from_tip,
        const CBlockIndex *target_block) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /**
     * \brief Find next blocks to download from a peer after a starting block.
     *
     * \param vBlocks      Vector of blocks to download which will be appended
     *                     to.
     * \param peer         Peer which blocks will be downloaded from.
     * \param state        Pointer to the state of the peer.
     * \param pindexWalk   Pointer to the starting block to add to vBlocks.
     * \param count        Maximum number of blocks to allow in vBlocks. No more
     *                     blocks will be added if it reaches this size.
     * \param nWindowEnd   Maximum height of blocks to allow in vBlocks. No
     *                     blocks will be added above this height.
     * \param activeChain  Optional pointer to a chain to compare against. If
     *                     provided, any next blocks which are already contained
     *                     in this chain will not be appended to vBlocks, but
     *                     instead will be used to update the
     *                     state->pindexLastCommonBlock pointer.
     * \param nodeStaller  Optional pointer to a NodeId variable that will
     *                     receive the ID of another peer that might be causing
     *                     this peer to stall. This is set to the ID of the peer
     *                     which first requested the first in-flight block in
     *                     the download window. It is only set if vBlocks is
     *                     empty at  the end of this function call and if
     *                     increasing nWindowEnd by 1 would cause it to be
     *                     non-empty (which indicates the download might be
     *                     stalled because every block in the window is in
     *                     flight and no other peer is trying to download the
     *                     next block).
     */
    void FindNextBlocks(std::vector<const CBlockIndex *> &vBlocks,
                        const Peer &peer, CNodeState *state,
                        const CBlockIndex *pindexWalk, unsigned int count,
                        int nWindowEnd, const CChain *activeChain = nullptr,
                        NodeId *nodeStaller = nullptr)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /** Multimap used to preserve insertion order */
    typedef std::multimap<BlockHash,
                          std::pair<NodeId, std::list<QueuedBlock>::iterator>>
        BlockDownloadMap;
    BlockDownloadMap mapBlocksInFlight GUARDED_BY(cs_main);

    /** When our tip was last updated. */
    std::atomic<std::chrono::seconds> m_last_tip_update{0s};

    /**
     * Determine whether or not a peer can request a transaction, and return it
     * (or nullptr if not found or not allowed).
     */
    CTransactionRef FindTxForGetData(const Peer &peer, const TxId &txid)
        LOCKS_EXCLUDED(cs_main)
            EXCLUSIVE_LOCKS_REQUIRED(!m_most_recent_block_mutex);

    void ProcessGetData(const Config &config, CNode &pfrom, Peer &peer,
                        const std::atomic<bool> &interruptMsgProc)
        EXCLUSIVE_LOCKS_REQUIRED(!m_most_recent_block_mutex,
                                 peer.m_getdata_requests_mutex,
                                 NetEventsInterface::g_msgproc_mutex)
            LOCKS_EXCLUDED(cs_main);

    /** Process a new block. Perform any post-processing housekeeping */
    void ProcessBlock(const Config &config, CNode &node,
                      const std::shared_ptr<const CBlock> &block,
                      bool force_processing, bool min_pow_checked);

    /**
     * When a peer sends us a valid block, instruct it to announce blocks to us
     * using CMPCTBLOCK if possible by adding its nodeid to the end of
     * lNodesAnnouncingHeaderAndIDs, and keeping that list under a certain size
     * by removing the first element if necessary.
     */
    void MaybeSetPeerAsAnnouncingHeaderAndIDs(NodeId nodeid)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /** Stack of nodes which we have set to announce using compact blocks */
    std::list<NodeId> lNodesAnnouncingHeaderAndIDs GUARDED_BY(cs_main);

    /** Number of peers from which we're downloading blocks. */
    int m_peers_downloading_from GUARDED_BY(cs_main) = 0;

    void AddToCompactExtraTransactions(const CTransactionRef &tx)
        EXCLUSIVE_LOCKS_REQUIRED(g_msgproc_mutex);

    /**
     * Orphan/conflicted/etc transactions that are kept for compact block
     * reconstruction.
     * The last
     * -blockreconstructionextratxn/DEFAULT_BLOCK_RECONSTRUCTION_EXTRA_TXN of
     * these are kept in a ring buffer
     */
    std::vector<CTransactionRef>
        vExtraTxnForCompact GUARDED_BY(g_msgproc_mutex);
    /** Offset into vExtraTxnForCompact to insert the next tx */
    size_t vExtraTxnForCompactIt GUARDED_BY(g_msgproc_mutex) = 0;

    /**
     * Check whether the last unknown block a peer advertised is not yet known.
     */
    void ProcessBlockAvailability(NodeId nodeid)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    /**
     * Update tracking information about which blocks a peer is assumed to have.
     */
    void UpdateBlockAvailability(NodeId nodeid, const BlockHash &hash)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    bool CanDirectFetch() EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /**
     * To prevent fingerprinting attacks, only send blocks/headers outside of
     * the active chain if they are no more than a month older (both in time,
     * and in best equivalent proof of work) than the best header chain we know
     * about and we fully-validated them at some point.
     */
    bool BlockRequestAllowed(const CBlockIndex *pindex)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    bool AlreadyHaveBlock(const BlockHash &block_hash)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    bool AlreadyHaveProof(const avalanche::ProofId &proofid);
    void ProcessGetBlockData(const Config &config, CNode &pfrom, Peer &peer,
                             const CInv &inv)
        EXCLUSIVE_LOCKS_REQUIRED(!m_most_recent_block_mutex);

    /**
     * Validation logic for compact filters request handling.
     *
     * May disconnect from the peer in the case of a bad request.
     *
     * @param[in]   node            The node that we received the request from
     * @param[in]   peer            The peer that we received the request from
     * @param[in]   filter_type     The filter type the request is for. Must be
     *                              basic filters.
     * @param[in]   start_height    The start height for the request
     * @param[in]   stop_hash       The stop_hash for the request
     * @param[in]   max_height_diff The maximum number of items permitted to
     *                              request, as specified in BIP 157
     * @param[out]  stop_index      The CBlockIndex for the stop_hash block, if
     *                              the request can be serviced.
     * @param[out]  filter_index    The filter index, if the request can be
     *                              serviced.
     * @return                      True if the request can be serviced.
     */
    bool PrepareBlockFilterRequest(CNode &node, Peer &peer,
                                   BlockFilterType filter_type,
                                   uint32_t start_height,
                                   const BlockHash &stop_hash,
                                   uint32_t max_height_diff,
                                   const CBlockIndex *&stop_index,
                                   BlockFilterIndex *&filter_index);

    /**
     * Handle a cfilters request.
     *
     * May disconnect from the peer in the case of a bad request.
     *
     * @param[in]   node            The node that we received the request from
     * @param[in]   peer            The peer that we received the request from
     * @param[in]   vRecv           The raw message received
     */
    void ProcessGetCFilters(CNode &node, Peer &peer, DataStream &vRecv);
    /**
     * Handle a cfheaders request.
     *
     * May disconnect from the peer in the case of a bad request.
     *
     * @param[in]   node            The node that we received the request from
     * @param[in]   peer            The peer that we received the request from
     * @param[in]   vRecv           The raw message received
     */
    void ProcessGetCFHeaders(CNode &node, Peer &peer, DataStream &vRecv);

    /**
     * Handle a getcfcheckpt request.
     *
     * May disconnect from the peer in the case of a bad request.
     *
     * @param[in]   node            The node that we received the request from
     * @param[in]   peer            The peer that we received the request from
     * @param[in]   vRecv           The raw message received
     */
    void ProcessGetCFCheckPt(CNode &node, Peer &peer, DataStream &vRecv);

    /**
     * Decide a response for an Avalanche poll about the given block.
     *
     * @param[in]   hash            The hash of the block being polled for
     * @return                      Our current vote for the block
     */
    uint32_t GetAvalancheVoteForBlock(const BlockHash &hash) const
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /**
     * Decide a response for an Avalanche poll about the given transaction.
     *
     * @param [in] avalanche The avalanche processor
     * @param[in] id         The id of the transaction being polled for
     * @return               Our current vote for the transaction
     */
    uint32_t GetAvalancheVoteForTx(const avalanche::Processor &avalanche,
                                   const TxId &id) const
        EXCLUSIVE_LOCKS_REQUIRED(!m_recent_rejects_mutex, !m_mempool.cs,
                                 !m_recent_confirmed_transactions_mutex);

    /**
     * Checks if address relay is permitted with peer. If needed, initializes
     * the m_addr_known bloom filter and sets m_addr_relay_enabled to true.
     *
     *  @return   True if address relay is enabled with peer
     *            False if address relay is disallowed
     */
    bool SetupAddressRelay(const CNode &node, Peer &peer)
        EXCLUSIVE_LOCKS_REQUIRED(g_msgproc_mutex);

    void AddAddressKnown(Peer &peer, const CAddress &addr)
        EXCLUSIVE_LOCKS_REQUIRED(g_msgproc_mutex);
    void PushAddress(Peer &peer, const CAddress &addr)
        EXCLUSIVE_LOCKS_REQUIRED(g_msgproc_mutex);

    /**
     * Manage reception of an avalanche proof.
     *
     * @return   False if the peer is misbehaving, true otherwise
     */
    bool ReceivedAvalancheProof(CNode &node, Peer &peer,
                                const avalanche::ProofRef &proof)
        EXCLUSIVE_LOCKS_REQUIRED(!m_peer_mutex, !cs_proofrequest,
                                 NetEventsInterface::g_msgproc_mutex);

    avalanche::ProofRef FindProofForGetData(const Peer &peer,
                                            const avalanche::ProofId &proofid,
                                            const std::chrono::seconds now)
        EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex);

    bool isPreferredDownloadPeer(const CNode &pfrom)
        EXCLUSIVE_LOCKS_REQUIRED(!m_peer_mutex);
};

const CNodeState *PeerManagerImpl::State(NodeId pnode) const
    EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
    std::map<NodeId, CNodeState>::const_iterator it = m_node_states.find(pnode);
    if (it == m_node_states.end()) {
        return nullptr;
    }

    return &it->second;
}

CNodeState *PeerManagerImpl::State(NodeId pnode)
    EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
    return const_cast<CNodeState *>(std::as_const(*this).State(pnode));
}

/**
 * Whether the peer supports the address. For example, a peer that does not
 * implement BIP155 cannot receive Tor v3 addresses because it requires
 * ADDRv2 (BIP155) encoding.
 */
static bool IsAddrCompatible(const Peer &peer, const CAddress &addr) {
    return peer.m_wants_addrv2 || addr.IsAddrV1Compatible();
}

void PeerManagerImpl::AddAddressKnown(Peer &peer, const CAddress &addr) {
    assert(peer.m_addr_known);
    peer.m_addr_known->insert(addr.GetKey());
}

void PeerManagerImpl::PushAddress(Peer &peer, const CAddress &addr) {
    // Known checking here is only to save space from duplicates.
    // Before sending, we'll filter it again for known addresses that were
    // added after addresses were pushed.
    assert(peer.m_addr_known);
    if (addr.IsValid() && !peer.m_addr_known->contains(addr.GetKey()) &&
        IsAddrCompatible(peer, addr)) {
        if (peer.m_addrs_to_send.size() >= m_opts.max_addr_to_send) {
            peer.m_addrs_to_send[m_rng.randrange(peer.m_addrs_to_send.size())] =
                addr;
        } else {
            peer.m_addrs_to_send.push_back(addr);
        }
    }
}

static void AddKnownTx(Peer &peer, const TxId &txid) {
    auto tx_relay = peer.GetTxRelay();
    if (!tx_relay) {
        return;
    }

    LOCK(tx_relay->m_tx_inventory_mutex);
    tx_relay->m_tx_inventory_known_filter.insert(txid);
    tx_relay->m_tx_inventory_to_send.Erase(txid);
}

static void AddKnownProof(Peer &peer, const avalanche::ProofId &proofid) {
    if (peer.m_proof_relay != nullptr) {
        LOCK(peer.m_proof_relay->m_proof_inventory_mutex);
        peer.m_proof_relay->m_proof_inventory_known_filter.insert(proofid);
        peer.m_proof_relay->m_proof_inventory_to_send.erase(proofid);
    }
}

bool PeerManagerImpl::isPreferredDownloadPeer(const CNode &pfrom) {
    PeerRef peer = GetPeerRef(pfrom.GetId());
    return peer && peer->m_preferred_download.load(std::memory_order_relaxed);
}
/** Whether this peer can serve us blocks. */
static bool CanServeBlocks(const Peer &peer) {
    return peer.m_their_services & (NODE_NETWORK | NODE_NETWORK_LIMITED);
}

/**
 * Whether this peer can only serve limited recent blocks (e.g. because
 * it prunes old blocks)
 */
static bool IsLimitedPeer(const Peer &peer) {
    return (!(peer.m_their_services & NODE_NETWORK) &&
            (peer.m_their_services & NODE_NETWORK_LIMITED));
}

std::chrono::microseconds
PeerManagerImpl::NextInvToInbounds(std::chrono::microseconds now,
                                   std::chrono::milliseconds average_interval) {
    auto &next_inv = m_next_inv_to_inbounds;
    if (next_inv.load() < now) {
        // If this function were called from multiple threads simultaneously
        // it would possible that both update the next send variable, and return
        // a different result to their caller. This is not possible in practice
        // as only the net processing thread invokes this function.
        next_inv = now + m_rng.rand_exp_duration(average_interval);
    }
    return next_inv;
}

bool PeerManagerImpl::IsBlockRequested(const BlockHash &hash) {
    return mapBlocksInFlight.count(hash);
}

bool PeerManagerImpl::IsBlockRequestedFromOutbound(const BlockHash &hash) {
    for (auto range = mapBlocksInFlight.equal_range(hash);
         range.first != range.second; range.first++) {
        auto [nodeid, block_it] = range.first->second;
        CNodeState &nodestate = *Assert(State(nodeid));
        if (!nodestate.m_is_inbound) {
            return true;
        }
    }

    return false;
}

void PeerManagerImpl::RemoveBlockRequest(const BlockHash &hash,
                                         std::optional<NodeId> from_peer) {
    auto range = mapBlocksInFlight.equal_range(hash);
    if (range.first == range.second) {
        // Block was not requested from any peer
        return;
    }

    // We should not have requested too many of this block
    Assume(mapBlocksInFlight.count(hash) <= MAX_CMPCTBLOCKS_INFLIGHT_PER_BLOCK);

    while (range.first != range.second) {
        auto [node_id, list_it] = range.first->second;

        if (from_peer && *from_peer != node_id) {
            range.first++;
            continue;
        }

        CNodeState &state = *Assert(State(node_id));

        if (state.vBlocksInFlight.begin() == list_it) {
            // First block on the queue was received, update the start download
            // time for the next one
            state.m_downloading_since =
                std::max(state.m_downloading_since,
                         GetTime<std::chrono::microseconds>());
        }
        state.vBlocksInFlight.erase(list_it);

        if (state.vBlocksInFlight.empty()) {
            // Last validated block on the queue for this peer was received.
            m_peers_downloading_from--;
        }
        state.m_stalling_since = 0us;

        range.first = mapBlocksInFlight.erase(range.first);
    }
}

bool PeerManagerImpl::BlockRequested(const Config &config, NodeId nodeid,
                                     const CBlockIndex &block,
                                     std::list<QueuedBlock>::iterator **pit) {
    const BlockHash &hash{block.GetBlockHash()};

    CNodeState *state = State(nodeid);
    assert(state != nullptr);

    Assume(mapBlocksInFlight.count(hash) <= MAX_CMPCTBLOCKS_INFLIGHT_PER_BLOCK);

    // Short-circuit most stuff in case it is from the same node
    for (auto range = mapBlocksInFlight.equal_range(hash);
         range.first != range.second; range.first++) {
        if (range.first->second.first == nodeid) {
            if (pit) {
                *pit = &range.first->second.second;
            }
            return false;
        }
    }

    // Make sure it's not being fetched already from same peer.
    RemoveBlockRequest(hash, nodeid);

    std::list<QueuedBlock>::iterator it = state->vBlocksInFlight.insert(
        state->vBlocksInFlight.end(),
        {&block, std::unique_ptr<PartiallyDownloadedBlock>(
                     pit ? new PartiallyDownloadedBlock(config, &m_mempool)
                         : nullptr)});
    if (state->vBlocksInFlight.size() == 1) {
        // We're starting a block download (batch) from this peer.
        state->m_downloading_since = GetTime<std::chrono::microseconds>();
        m_peers_downloading_from++;
    }

    auto itInFlight = mapBlocksInFlight.insert(
        std::make_pair(hash, std::make_pair(nodeid, it)));

    if (pit) {
        *pit = &itInFlight->second.second;
    }

    return true;
}

void PeerManagerImpl::MaybeSetPeerAsAnnouncingHeaderAndIDs(NodeId nodeid) {
    AssertLockHeld(cs_main);

    // When in -blocksonly mode, never request high-bandwidth mode from peers.
    // Our mempool will not contain the transactions necessary to reconstruct
    // the compact block.
    if (m_opts.ignore_incoming_txs) {
        return;
    }

    CNodeState *nodestate = State(nodeid);
    if (!nodestate) {
        LogEvent(BCLog::NET, "peer_state_unavailable",
                 "node state unavailable: peer={peer_id}")
            .Field(BCLog::LogField::PeerId, nodeid);
        return;
    }
    if (!nodestate->m_provides_cmpctblocks) {
        return;
    }
    int num_outbound_hb_peers = 0;
    for (std::list<NodeId>::iterator it = lNodesAnnouncingHeaderAndIDs.begin();
         it != lNodesAnnouncingHeaderAndIDs.end(); it++) {
        if (*it == nodeid) {
            lNodesAnnouncingHeaderAndIDs.erase(it);
            lNodesAnnouncingHeaderAndIDs.push_back(nodeid);
            return;
        }
        CNodeState *state = State(*it);
        if (state != nullptr && !state->m_is_inbound) {
            ++num_outbound_hb_peers;
        }
    }
    if (nodestate->m_is_inbound) {
        // If we're adding an inbound HB peer, make sure we're not removing
        // our last outbound HB peer in the process.
        if (lNodesAnnouncingHeaderAndIDs.size() >= 3 &&
            num_outbound_hb_peers == 1) {
            CNodeState *remove_node =
                State(lNodesAnnouncingHeaderAndIDs.front());
            if (remove_node != nullptr && !remove_node->m_is_inbound) {
                // Put the HB outbound peer in the second slot, so that it
                // doesn't get removed.
                std::swap(lNodesAnnouncingHeaderAndIDs.front(),
                          *std::next(lNodesAnnouncingHeaderAndIDs.begin()));
            }
        }
    }
    m_connman.ForNode(nodeid, [this](CNode *pfrom) EXCLUSIVE_LOCKS_REQUIRED(
                                  ::cs_main) {
        AssertLockHeld(::cs_main);
        if (lNodesAnnouncingHeaderAndIDs.size() >= 3) {
            // As per BIP152, we only get 3 of our peers to announce
            // blocks using compact encodings.
            m_connman.ForNode(
                lNodesAnnouncingHeaderAndIDs.front(), [this](CNode *pnodeStop) {
                    MakeAndPushMessage(*pnodeStop, NetMsgType::SENDCMPCT,
                                       /*high_bandwidth=*/false,
                                       /*version=*/CMPCTBLOCKS_VERSION);
                    // save BIP152 bandwidth state: we select peer to be
                    // low-bandwidth
                    pnodeStop->m_bip152_highbandwidth_to = false;
                    return true;
                });
            lNodesAnnouncingHeaderAndIDs.pop_front();
        }
        MakeAndPushMessage(*pfrom, NetMsgType::SENDCMPCT,
                           /*high_bandwidth=*/true,
                           /*version=*/CMPCTBLOCKS_VERSION);
        // save BIP152 bandwidth state: we select peer to be high-bandwidth
        pfrom->m_bip152_highbandwidth_to = true;
        lNodesAnnouncingHeaderAndIDs.push_back(pfrom->GetId());
        return true;
    });
}

bool PeerManagerImpl::TipMayBeStale() {
    AssertLockHeld(cs_main);
    const Consensus::Params &consensusParams = m_chainparams.GetConsensus();
    if (m_last_tip_update.load() == 0s) {
        m_last_tip_update = GetTime<std::chrono::seconds>();
    }
    return m_last_tip_update.load() <
               GetTime<std::chrono::seconds>() -
                   std::chrono::seconds{consensusParams.nPowTargetSpacing *
                                        3} &&
           mapBlocksInFlight.empty();
}

bool PeerManagerImpl::CanDirectFetch() {
    return m_chainman.ActiveChain().Tip()->Time() >
           GetAdjustedTime() -
               m_chainparams.GetConsensus().PowTargetSpacing() * 20;
}

static bool PeerHasHeader(CNodeState *state, const CBlockIndex *pindex)
    EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
    if (state->pindexBestKnownBlock &&
        pindex == state->pindexBestKnownBlock->GetAncestor(pindex->nHeight)) {
        return true;
    }
    if (state->pindexBestHeaderSent &&
        pindex == state->pindexBestHeaderSent->GetAncestor(pindex->nHeight)) {
        return true;
    }
    return false;
}

void PeerManagerImpl::ProcessBlockAvailability(NodeId nodeid) {
    CNodeState *state = State(nodeid);
    assert(state != nullptr);

    if (!state->hashLastUnknownBlock.IsNull()) {
        const CBlockIndex *pindex =
            m_chainman.m_blockman.LookupBlockIndex(state->hashLastUnknownBlock);
        if (pindex && pindex->nChainWork > 0) {
            if (state->pindexBestKnownBlock == nullptr ||
                pindex->nChainWork >= state->pindexBestKnownBlock->nChainWork) {
                state->pindexBestKnownBlock = pindex;
            }
            state->hashLastUnknownBlock.SetNull();
        }
    }
}

void PeerManagerImpl::UpdateBlockAvailability(NodeId nodeid,
                                              const BlockHash &hash) {
    CNodeState *state = State(nodeid);
    assert(state != nullptr);

    ProcessBlockAvailability(nodeid);

    const CBlockIndex *pindex = m_chainman.m_blockman.LookupBlockIndex(hash);
    if (pindex && pindex->nChainWork > 0) {
        // An actually better block was announced.
        if (state->pindexBestKnownBlock == nullptr ||
            pindex->nChainWork >= state->pindexBestKnownBlock->nChainWork) {
            state->pindexBestKnownBlock = pindex;
        }
    } else {
        // An unknown block was announced; just assume that the latest one is
        // the best one.
        state->hashLastUnknownBlock = hash;
    }
}

// Logic for calculating which blocks to download from a given peer, given
// our current tip.
void PeerManagerImpl::FindNextBlocksToDownload(
    const Peer &peer, unsigned int count,
    std::vector<const CBlockIndex *> &vBlocks, NodeId &nodeStaller) {
    if (count == 0) {
        return;
    }

    vBlocks.reserve(vBlocks.size() + count);
    CNodeState *state = State(peer.m_id);
    assert(state != nullptr);

    // Make sure pindexBestKnownBlock is up to date, we'll need it.
    ProcessBlockAvailability(peer.m_id);

    if (state->pindexBestKnownBlock == nullptr ||
        state->pindexBestKnownBlock->nChainWork <
            m_chainman.ActiveChain().Tip()->nChainWork ||
        state->pindexBestKnownBlock->nChainWork <
            m_chainman.MinimumChainWork()) {
        // This peer has nothing interesting.
        return;
    }

    // When we sync with AssumeUtxo and discover the snapshot is not in the
    // peer's best chain, abort: We can't reorg to this chain due to missing
    // undo data until the background sync has finished, so downloading blocks
    // from it would be futile.
    const CBlockIndex *snap_base{m_chainman.GetSnapshotBaseBlock()};
    if (snap_base && state->pindexBestKnownBlock->GetAncestor(
                         snap_base->nHeight) != snap_base) {
        LogEvent(BCLog::NET, "peer_snapshot_chain_missing",
                 "Not downloading blocks from peer={peer_id}, which doesn't "
                 "have the snapshot block in its best chain.")
            .Field(BCLog::LogField::PeerId, peer.m_id);
        return;
    }

    // Bootstrap quickly by guessing a parent of our best tip is the forking
    // point. Guessing wrong in either direction is not a problem. Also reset
    // pindexLastCommonBlock after a snapshot was loaded, so that blocks after
    // the snapshot will be prioritised for download.
    if (state->pindexLastCommonBlock == nullptr ||
        (snap_base &&
         state->pindexLastCommonBlock->nHeight < snap_base->nHeight)) {
        state->pindexLastCommonBlock =
            m_chainman
                .ActiveChain()[std::min(state->pindexBestKnownBlock->nHeight,
                                        m_chainman.ActiveChain().Height())];
    }

    // If the peer reorganized, our previous pindexLastCommonBlock may not be an
    // ancestor of its current tip anymore. Go back enough to fix that.
    state->pindexLastCommonBlock = LastCommonAncestor(
        state->pindexLastCommonBlock, state->pindexBestKnownBlock);
    if (state->pindexLastCommonBlock == state->pindexBestKnownBlock) {
        return;
    }

    const CBlockIndex *pindexWalk = state->pindexLastCommonBlock;
    // Never fetch further than the best block we know the peer has, or more
    // than BLOCK_DOWNLOAD_WINDOW + 1 beyond the last linked block we have in
    // common with this peer. The +1 is so we can detect stalling, namely if we
    // would be able to download that next block if the window were 1 larger.
    int nWindowEnd =
        state->pindexLastCommonBlock->nHeight + BLOCK_DOWNLOAD_WINDOW;

    FindNextBlocks(vBlocks, peer, state, pindexWalk, count, nWindowEnd,
                   &m_chainman.ActiveChain(), &nodeStaller);
}

void PeerManagerImpl::TryDownloadingHistoricalBlocks(
    const Peer &peer, unsigned int count,
    std::vector<const CBlockIndex *> &vBlocks, const CBlockIndex *from_tip,
    const CBlockIndex *target_block) {
    Assert(from_tip);
    Assert(target_block);

    if (vBlocks.size() >= count) {
        return;
    }

    vBlocks.reserve(count);
    CNodeState *state = Assert(State(peer.m_id));

    if (state->pindexBestKnownBlock == nullptr ||
        state->pindexBestKnownBlock->GetAncestor(target_block->nHeight) !=
            target_block) {
        // This peer can't provide us the complete series of blocks leading up
        // to the assumeutxo snapshot base.
        //
        // Presumably this peer's chain has less work than our ActiveChain()'s
        // tip, or else we will eventually crash when we try to reorg to it. Let
        // other logic deal with whether we disconnect this peer.
        //
        // TODO at some point in the future, we might choose to request what
        // blocks this peer does have from the historical chain, despite it not
        // having a complete history beneath the snapshot base.
        return;
    }

    FindNextBlocks(vBlocks, peer, state, from_tip, count,
                   std::min<int>(from_tip->nHeight + BLOCK_DOWNLOAD_WINDOW,
                                 target_block->nHeight));
}

void PeerManagerImpl::FindNextBlocks(std::vector<const CBlockIndex *> &vBlocks,
                                     const Peer &peer, CNodeState *state,
                                     const CBlockIndex *pindexWalk,
                                     unsigned int count, int nWindowEnd,
                                     const CChain *activeChain,
                                     NodeId *nodeStaller) {
    std::vector<const CBlockIndex *> vToFetch;
    int nMaxHeight =
        std::min<int>(state->pindexBestKnownBlock->nHeight, nWindowEnd + 1);
    NodeId waitingfor = -1;
    while (pindexWalk->nHeight < nMaxHeight) {
        // Read up to 128 (or more, if more blocks than that are needed)
        // successors of pindexWalk (towards pindexBestKnownBlock) into
        // vToFetch. We fetch 128, because CBlockIndex::GetAncestor may be as
        // expensive as iterating over ~100 CBlockIndex* entries anyway.
        int nToFetch = std::min(nMaxHeight - pindexWalk->nHeight,
                                std::max<int>(count - vBlocks.size(), 128));
        vToFetch.resize(nToFetch);
        pindexWalk = state->pindexBestKnownBlock->GetAncestor(
            pindexWalk->nHeight + nToFetch);
        vToFetch[nToFetch - 1] = pindexWalk;
        for (unsigned int i = nToFetch - 1; i > 0; i--) {
            vToFetch[i - 1] = vToFetch[i]->pprev;
        }

        // Iterate over those blocks in vToFetch (in forward direction), adding
        // the ones that are not yet downloaded and not in flight to vBlocks. In
        // the meantime, update pindexLastCommonBlock as long as all ancestors
        // are already downloaded, or if it's already part of our chain (and
        // therefore don't need it even if pruned).
        for (const CBlockIndex *pindex : vToFetch) {
            if (!pindex->IsValid(BlockValidity::TREE)) {
                // We consider the chain that this peer is on invalid.
                return;
            }
            if (pindex->nStatus.hasData() ||
                (activeChain && activeChain->Contains(pindex))) {
                if (activeChain && pindex->HaveNumChainTxs()) {
                    state->pindexLastCommonBlock = pindex;
                }
            } else if (!IsBlockRequested(pindex->GetBlockHash())) {
                // The block is not already downloaded, and not yet in flight.
                if (pindex->nHeight > nWindowEnd) {
                    // We reached the end of the window.
                    if (vBlocks.size() == 0 && waitingfor != peer.m_id) {
                        // We aren't able to fetch anything, but we would be if
                        // the download window was one larger.
                        if (nodeStaller) {
                            *nodeStaller = waitingfor;
                        }
                    }
                    return;
                }
                vBlocks.push_back(pindex);
                if (vBlocks.size() == count) {
                    return;
                }
            } else if (waitingfor == -1) {
                // This is the first already-in-flight block.
                waitingfor =
                    mapBlocksInFlight.lower_bound(pindex->GetBlockHash())
                        ->second.first;
            }
        }
    }
}

} // namespace

template <class InvId>
static bool TooManyAnnouncements(const CNode &node,
                                 const InvRequestTracker<InvId> &requestTracker,
                                 const DataRequestParameters &requestParams) {
    return !node.HasPermission(
               requestParams.bypass_request_limits_permissions) &&
           requestTracker.Count(node.GetId()) >=
               requestParams.max_peer_announcements;
}

/**
 * Compute the request time for this announcement, current time plus delays for:
 *   - nonpref_peer_delay for announcements from non-preferred connections
 *   - overloaded_peer_delay for announcements from peers which have at least
 *     max_peer_request_in_flight requests in flight (and don't have
 * NetPermissionFlags::Relay).
 */
template <class InvId>
static std::chrono::microseconds
ComputeRequestTime(const CNode &node,
                   const InvRequestTracker<InvId> &requestTracker,
                   const DataRequestParameters &requestParams,
                   std::chrono::microseconds current_time, bool preferred) {
    auto delay = std::chrono::microseconds{0};

    if (!preferred) {
        delay += requestParams.nonpref_peer_delay;
    }

    if (!node.HasPermission(requestParams.bypass_request_limits_permissions) &&
        requestTracker.CountInFlight(node.GetId()) >=
            requestParams.max_peer_request_in_flight) {
        delay += requestParams.overloaded_peer_delay;
    }

    return current_time + delay;
}

void PeerManagerImpl::PushNodeVersion(const Config &config, CNode &pnode,
                                      const Peer &peer) {
    uint64_t my_services{peer.m_our_services};
    const int64_t nTime{count_seconds(GetTime<std::chrono::seconds>())};
    uint64_t nonce = pnode.GetLocalNonce();
    const int nNodeStartingHeight{m_best_height};
    NodeId nodeid = pnode.GetId();
    CAddress addr = pnode.addr;
    uint64_t extraEntropy = pnode.GetLocalExtraEntropy();

    CService addr_you =
        addr.IsRoutable() && !IsProxy(addr) && addr.IsAddrV1Compatible()
            ? addr
            : CService();
    uint64_t your_services{addr.nServices};

    const bool tx_relay{!RejectIncomingTxs(pnode)};
    MakeAndPushMessage(
        // your_services, addr_you: Together the pre-version-31402 serialization
        //     of CAddress "addrYou" (without nTime)
        // my_services, CService(): Together the pre-version-31402 serialization
        //     of CAddress "addrMe" (without nTime)
        pnode, NetMsgType::VERSION, PROTOCOL_VERSION, my_services, nTime,
        your_services, WithParams(CNetAddr::V1, addr_you), my_services,
        WithParams(CNetAddr::V1, CService{}), nonce, userAgent(config),
        nNodeStartingHeight, tx_relay, extraEntropy);

    if (fLogIPs) {
        LogDebug(BCLog::NET,
                 "send version message: version %d, blocks=%d, them=%s, "
                 "txrelay=%d, peer=%d\n",
                 PROTOCOL_VERSION, nNodeStartingHeight,
                 addr_you.ToStringAddrPort(), tx_relay, nodeid);
    } else {
        LogDebug(BCLog::NET,
                 "send version message: version %d, blocks=%d, "
                 "txrelay=%d, peer=%d\n",
                 PROTOCOL_VERSION, nNodeStartingHeight, tx_relay, nodeid);
    }
}

void PeerManagerImpl::AddTxAnnouncement(const CNode &node, const TxId &txid,
                                        std::chrono::microseconds current_time,
                                        const DataRequestParameters &params,
                                        bool preferred) {
    AssertLockHeld(cs_txrequest);

    if (TooManyAnnouncements(node, m_txrequest, params)) {
        return;
    }

    auto reqtime =
        ComputeRequestTime(node, m_txrequest, params, current_time, preferred);

    m_txrequest.ReceivedInv(node.GetId(), txid, preferred, reqtime);
}

void PeerManagerImpl::AddProofAnnouncement(
    const CNode &node, const avalanche::ProofId &proofid,
    std::chrono::microseconds current_time, bool preferred) {
    // For m_proofrequest
    AssertLockHeld(cs_proofrequest);

    if (TooManyAnnouncements(node, m_proofrequest, PROOF_REQUEST_PARAMS)) {
        return;
    }

    auto reqtime = ComputeRequestTime(
        node, m_proofrequest, PROOF_REQUEST_PARAMS, current_time, preferred);

    m_proofrequest.ReceivedInv(node.GetId(), proofid, preferred, reqtime);
}

void PeerManagerImpl::UpdateLastBlockAnnounceTime(NodeId node,
                                                  int64_t time_in_seconds) {
    LOCK(cs_main);
    CNodeState *state = State(node);
    if (state) {
        state->m_last_block_announcement = time_in_seconds;
    }
}

void PeerManagerImpl::InitializeNode(const Config &config, CNode &node,
                                     ServiceFlags our_services) {
    NodeId nodeid = node.GetId();
    m_full_recon.RemovePeer(nodeid);
    m_v2_protocol_handler.RemovePeer(nodeid);
    {
        LOCK(cs_main);
        m_node_states.emplace_hint(m_node_states.end(),
                                   std::piecewise_construct,
                                   std::forward_as_tuple(nodeid),
                                   std::forward_as_tuple(node.IsInboundConn()));
    }
    WITH_LOCK(cs_txrequest, assert(m_txrequest.Count(nodeid) == 0));

    if (NetPermissions::HasFlag(node.m_permission_flags,
                                NetPermissionFlags::BloomFilter)) {
        our_services = static_cast<ServiceFlags>(our_services | NODE_BLOOM);
    }

    PeerRef peer = std::make_shared<Peer>(nodeid, our_services, !!m_avalanche);
    {
        LOCK(m_peer_mutex);
        m_peer_map.emplace_hint(m_peer_map.end(), nodeid, peer);
    }
    m_v2_protocol_handler.RegisterPeerNode(node);
    if (!node.IsInboundConn()) {
        PushNodeVersion(config, node, *peer);
    }
}

void PeerManagerImpl::ReattemptInitialBroadcast(CScheduler &scheduler) {
    std::set<TxId> unbroadcast_txids = m_mempool.GetUnbroadcastTxs();

    for (const TxId &txid : unbroadcast_txids) {
        // Sanity check: all unbroadcast txns should exist in the mempool
        if (m_mempool.exists(txid)) {
            RelayTransaction(txid);
        } else {
            m_mempool.RemoveUnbroadcastTx(txid, true);
        }
    }

    if (m_avalanche) {
        // Get and sanitize the list of proofids to broadcast. The RelayProof
        // call is done in a second loop to avoid locking cs_vNodes while
        // cs_peerManager is locked which would cause a potential deadlock due
        // to reversed lock order.
        auto unbroadcasted_proofids =
            m_avalanche->withPeerManager([&](avalanche::PeerManager &pm) {
                auto unbroadcasted_proofids = pm.getUnbroadcastProofs();

                auto it = unbroadcasted_proofids.begin();
                while (it != unbroadcasted_proofids.end()) {
                    // Sanity check: all unbroadcast proofs should be bound to a
                    // peer in the peermanager
                    if (!pm.isBoundToPeer(*it)) {
                        pm.removeUnbroadcastProof(*it);
                        it = unbroadcasted_proofids.erase(it);
                        continue;
                    }

                    ++it;
                }

                return unbroadcasted_proofids;
            });

        // Remaining proofids are the ones to broadcast
        for (const auto &proofid : unbroadcasted_proofids) {
            RelayProof(proofid);
        }
    }

    // Schedule next run for 10-15 minutes in the future.
    // We add randomness on every cycle to avoid the possibility of P2P
    // fingerprinting.
    const auto reattemptBroadcastInterval =
        10min + FastRandomContext().randrange<std::chrono::milliseconds>(5min);
    scheduler.scheduleFromNow([&] { ReattemptInitialBroadcast(scheduler); },
                              reattemptBroadcastInterval);
}

void PeerManagerImpl::UpdateAvalancheStatistics() const {
    m_connman.ForEachNode([](CNode *pnode) {
        pnode->updateAvailabilityScore(AVALANCHE_STATISTICS_DECAY_FACTOR);
    });
}

void PeerManagerImpl::AvalanchePeriodicNetworking(CScheduler &scheduler) const {
    const auto now = GetTime<std::chrono::seconds>();
    std::vector<NodeId> avanode_ids;
    bool fQuorumEstablished;
    bool fShouldRequestMoreNodes;

    if (!m_avalanche) {
        // Not enabled or not ready yet, retry later
        goto scheduleLater;
    }

    m_avalanche->sendDelayedAvahello();

    fQuorumEstablished = m_avalanche->isQuorumEstablished();
    fShouldRequestMoreNodes =
        m_avalanche->withPeerManager([&](avalanche::PeerManager &pm) {
            return pm.shouldRequestMoreNodes();
        });

    m_connman.ForEachNode([&](CNode *pnode) {
        // Build a list of the avalanche peers nodeids
        if (pnode->m_avalanche_enabled) {
            avanode_ids.push_back(pnode->GetId());
        }

        PeerRef peer = GetPeerRef(pnode->GetId());
        if (peer == nullptr) {
            return;
        }
        // If a proof radix tree timed out, cleanup
        if (peer->m_proof_relay &&
            now > (peer->m_proof_relay->lastSharedProofsUpdate.load() +
                   AVALANCHE_AVAPROOFS_TIMEOUT)) {
            peer->m_proof_relay->sharedProofs = {};
        }
    });

    if (avanode_ids.empty()) {
        // No node is available for messaging, retry later
        goto scheduleLater;
    }

    Shuffle(avanode_ids.begin(), avanode_ids.end(), FastRandomContext());

    // Request avalanche addresses from our peers
    for (NodeId avanodeId : avanode_ids) {
        const bool sentGetavaaddr =
            m_connman.ForNode(avanodeId, [&](CNode *pavanode) {
                if (!fQuorumEstablished || !pavanode->IsInboundConn()) {
                    MakeAndPushMessage(*pavanode, NetMsgType::GETAVAADDR);
                    PeerRef peer = GetPeerRef(avanodeId);
                    WITH_LOCK(peer->m_addr_token_bucket_mutex,
                              peer->m_addr_token_bucket +=
                              m_opts.max_addr_to_send);
                    return true;
                }
                return false;
            });

        // If we have no reason to believe that we need more nodes, only request
        // addresses from one of our peers.
        if (sentGetavaaddr && fQuorumEstablished && !fShouldRequestMoreNodes) {
            break;
        }
    }

    if (m_chainman.IsInitialBlockDownload()) {
        // Don't request proofs while in IBD. We're likely to orphan them
        // because we don't have the UTXOs.
        goto scheduleLater;
    }

    // If we never had an avaproofs message yet, be kind and only request to a
    // subset of our peers as we expect a ton of avaproofs message in the
    // process.
    if (m_avalanche->getAvaproofsNodeCounter() == 0) {
        avanode_ids.resize(std::min<size_t>(avanode_ids.size(), 3));
    }

    for (NodeId nodeid : avanode_ids) {
        // Send a getavaproofs to all of our peers
        m_connman.ForNode(nodeid, [&](CNode *pavanode) {
            PeerRef peer = GetPeerRef(nodeid);
            if (peer->m_proof_relay) {
                MakeAndPushMessage(*pavanode, NetMsgType::GETAVAPROOFS);
                peer->m_proof_relay->compactproofs_requested = true;
            }
            return true;
        });
    }

scheduleLater:
    // Schedule next run for 2-5 minutes in the future.
    // We add randomness on every cycle to avoid the possibility of P2P
    // fingerprinting.
    const auto avalanchePeriodicNetworkingInterval =
        2min + FastRandomContext().randrange<std::chrono::milliseconds>(3min);
    scheduler.scheduleFromNow([&] { AvalanchePeriodicNetworking(scheduler); },
                              avalanchePeriodicNetworkingInterval);
}

void PeerManagerImpl::MaybeAnnounceSnowstormPeer(const CNode &node, Peer &peer) {
    auto *snowstorm{node::GetSnowstorm()};
    if (!snowstorm || peer.m_snowstorm_announced ||
        !(peer.m_txrelay_features & txrelay::TXRELAY_SNOWSTORM)) {
        return;
    }
    // A peer in initial block download can't answer for bodies, so it mustn't
    // count towards anyone's sample, and neither side polls until both are past it.
    if (!peer.m_snowstorm_peer_ready || m_chainman.IsInitialBlockDownload()) return;
    const auto rtt{node.m_min_ping_time.load()};
    if (rtt == std::chrono::microseconds::max()) return;
    peer.m_snowstorm_announced = true;
    snowstorm->OnPeerReady(node.GetId(), rtt, !node.IsInboundConn());
}

void PeerManagerImpl::MaybeSendSnowstormState(CNode &node, Peer &peer) {
    const auto *snowstorm{node::GetSnowstorm()};
    if (!snowstorm || !(peer.m_txrelay_features & txrelay::TXRELAY_SNOWSTORM)) return;
    const uint8_t flags = (m_chainman.IsInitialBlockDownload() ? 0 : node::SNOWSTORM_STATE_READY) |
                          (snowstorm->ReconcilesExclusively() ? node::SNOWSTORM_STATE_EXCLUSIVE : 0);
    if (flags != peer.m_snowstorm_state_sent) {
        peer.m_snowstorm_state_sent = flags;
        MakeAndPushMessage(node, std::string{node::SNOWSTORM_MSG_STATE}, flags);
    }
    // The end of our own initial block download arrives through no message.
    MaybeAnnounceSnowstormPeer(node, peer);
}

void PeerManagerImpl::FinalizeNode(const Config &config, const CNode &node) {
    NodeId nodeid = node.GetId();
    if (auto *snowstorm{node::GetSnowstorm()}) snowstorm->OnPeerGone(nodeid);
    m_full_recon.RemovePeer(nodeid);
    m_v2_protocol_handler.RemovePeer(nodeid);
    {
        LOCK(cs_main);
        {
            // We remove the PeerRef from g_peer_map here, but we don't always
            // destruct the Peer. Sometimes another thread is still holding a
            // PeerRef, so the refcount is >= 1. Be careful not to do any
            // processing here that assumes Peer won't be changed before it's
            // destructed.
            PeerRef peer = RemovePeer(nodeid);
            assert(peer != nullptr);
            LOCK(m_peer_mutex);
            m_peer_map.erase(nodeid);
        }
        CNodeState *state = State(nodeid);
        assert(state != nullptr);

        if (state->fSyncStarted) {
            nSyncStarted--;
        }

        for (const QueuedBlock &entry : state->vBlocksInFlight) {
            auto range =
                mapBlocksInFlight.equal_range(entry.pindex->GetBlockHash());
            while (range.first != range.second) {
                auto [node_id, list_it] = range.first->second;
                if (node_id != nodeid) {
                    range.first++;
                } else {
                    range.first = mapBlocksInFlight.erase(range.first);
                }
            }
        }
        m_mempool.withOrphanage([nodeid](TxOrphanage &orphanage) {
            orphanage.EraseForPeer(nodeid);
        });
        WITH_LOCK(cs_txrequest, m_txrequest.DisconnectedPeer(nodeid));
        m_num_preferred_download_peers -= state->fPreferredDownload;
        m_peers_downloading_from -= (!state->vBlocksInFlight.empty());
        assert(m_peers_downloading_from >= 0);
        m_outbound_peers_with_protect_from_disconnect -=
            state->m_chain_sync.m_protect;
        assert(m_outbound_peers_with_protect_from_disconnect >= 0);

        m_node_states.erase(nodeid);

        if (m_node_states.empty()) {
            // Do a consistency check after the last peer is removed.
            assert(mapBlocksInFlight.empty());
            assert(m_num_preferred_download_peers == 0);
            assert(m_peers_downloading_from == 0);
            assert(m_outbound_peers_with_protect_from_disconnect == 0);
            WITH_LOCK(cs_txrequest, assert(m_txrequest.Size() == 0));
            assert(m_mempool.withOrphanage([](const TxOrphanage &orphanage) {
                return orphanage.Size();
            }) == 0);
        }
    }

    if (node.fSuccessfullyConnected && !node.IsBlockOnlyConn() &&
        !node.IsInboundConn()) {
        // Only change visible addrman state for full outbound peers. We don't
        // call Connected() for feeler connections since they don't have
        // fSuccessfullyConnected set.
        m_addrman.Connected(node.addr);
    }
    {
        LOCK(m_headers_presync_mutex);
        m_headers_presync_stats.erase(nodeid);
    }

    WITH_LOCK(cs_proofrequest, m_proofrequest.DisconnectedPeer(nodeid));

    LogEvent(BCLog::NET, "peer_state_cleared",
             "Cleared nodestate for peer={peer_id}")
        .Field(BCLog::LogField::PeerId, nodeid);
}

PeerRef PeerManagerImpl::GetPeerRef(NodeId id) const {
    LOCK(m_peer_mutex);
    auto it = m_peer_map.find(id);
    return it != m_peer_map.end() ? it->second : nullptr;
}

PeerRef PeerManagerImpl::RemovePeer(NodeId id) {
    PeerRef ret;
    LOCK(m_peer_mutex);
    auto it = m_peer_map.find(id);
    if (it != m_peer_map.end()) {
        ret = std::move(it->second);
        m_peer_map.erase(it);
    }
    return ret;
}

bool PeerManagerImpl::GetNodeStateStats(NodeId nodeid,
                                        CNodeStateStats &stats) const {
    {
        LOCK(cs_main);
        const CNodeState *state = State(nodeid);
        if (state == nullptr) {
            return false;
        }
        stats.nSyncHeight = state->pindexBestKnownBlock
                                ? state->pindexBestKnownBlock->nHeight
                                : -1;
        stats.nCommonHeight = state->pindexLastCommonBlock
                                  ? state->pindexLastCommonBlock->nHeight
                                  : -1;
        for (const QueuedBlock &queue : state->vBlocksInFlight) {
            if (queue.pindex) {
                stats.vHeightInFlight.push_back(queue.pindex->nHeight);
            }
        }
    }

    PeerRef peer = GetPeerRef(nodeid);
    if (peer == nullptr) {
        return false;
    }
    stats.their_services = peer->m_their_services;
    stats.m_starting_height = peer->m_starting_height;
    // It is common for nodes with good ping times to suddenly become lagged,
    // due to a new block arriving or other large transfer.
    // Merely reporting pingtime might fool the caller into thinking the node
    // was still responsive, since pingtime does not update until the ping is
    // complete, which might take a while. So, if a ping is taking an unusually
    // long time in flight, the caller can immediately detect that this is
    // happening.
    auto ping_wait{0us};
    if ((0 != peer->m_ping_nonce_sent) &&
        (0 != peer->m_ping_start.load().count())) {
        ping_wait =
            GetTime<std::chrono::microseconds>() - peer->m_ping_start.load();
    }

    if (auto tx_relay = peer->GetTxRelay()) {
        stats.m_relay_txs = WITH_LOCK(tx_relay->m_bloom_filter_mutex,
                                      return tx_relay->m_relay_txs);
        stats.m_fee_filter_received = tx_relay->m_fee_filter_received.load();
        LOCK(tx_relay->m_tx_inventory_mutex);
        stats.m_last_inv_seq = tx_relay->m_last_inv_sequence;
        stats.m_inv_to_send = tx_relay->m_tx_inventory_to_send.Size();
    } else {
        stats.m_relay_txs = false;
        stats.m_fee_filter_received = Amount::zero();
        stats.m_inv_to_send = 0;
    }

    stats.m_ping_wait = ping_wait;
    stats.m_addr_processed = peer->m_addr_processed.load();
    stats.m_addr_rate_limited = peer->m_addr_rate_limited.load();
    stats.m_addr_relay_enabled = peer->m_addr_relay_enabled.load();
    {
        LOCK(peer->m_headers_sync_mutex);
        if (peer->m_headers_sync) {
            stats.presync_height = peer->m_headers_sync->GetPresyncHeight();
        }
    }

    return true;
}

void PeerManagerImpl::AddToCompactExtraTransactions(const CTransactionRef &tx) {
    if (m_opts.max_extra_txs <= 0) {
        return;
    }

    if (!vExtraTxnForCompact.size()) {
        vExtraTxnForCompact.resize(m_opts.max_extra_txs);
    }

    vExtraTxnForCompact[vExtraTxnForCompactIt] = tx;
    vExtraTxnForCompactIt = (vExtraTxnForCompactIt + 1) % m_opts.max_extra_txs;
}

void PeerManagerImpl::Misbehaving(Peer &peer, const std::string &message) {
    Misbehaving(peer, node::ClassifyMisbehavior(message), message);
}

void PeerManagerImpl::Misbehaving(Peer &peer, node::MisbehaviorReason reason,
                                  const std::string &message) {
    if (auto *metrics{node::GetNodeMetrics()}) {
        metrics->p2p_misbehavior.Add(size_t(reason));
    }
    LOCK(peer.m_misbehavior_mutex);

    const std::string message_prefixed =
        message.empty() ? "" : (": " + message);
    peer.m_should_discourage = true;
    LogEvent(BCLog::NET, "peer_misbehavior",
             "Misbehaving: peer={peer_id}{reason}")
        .Field(BCLog::LogField::PeerId, peer.m_id)
        .Field(BCLog::LogField::Reason, message_prefixed);
}

void PeerManagerImpl::MaybePunishNodeForBlock(NodeId nodeid,
                                              const BlockValidationState &state,
                                              bool via_compact_block,
                                              const std::string &message) {
    PeerRef peer{GetPeerRef(nodeid)};
    switch (state.GetResult()) {
        case BlockValidationResult::BLOCK_RESULT_UNSET:
            break;
        case BlockValidationResult::BLOCK_HEADER_LOW_WORK:
            // We didn't try to process the block because the header chain may
            // have too little work.
            break;
        // The node is providing invalid data:
        case BlockValidationResult::BLOCK_CONSENSUS:
        case BlockValidationResult::BLOCK_MUTATED:
            if (!via_compact_block) {
                if (peer) {
                    Misbehaving(*peer, node::MisbehaviorReason::INVALID_BLOCK,
                                message);
                }
                return;
            }
            break;
        case BlockValidationResult::BLOCK_CACHED_INVALID: {
            LOCK(cs_main);
            CNodeState *node_state = State(nodeid);
            if (node_state == nullptr) {
                break;
            }

            // Ban outbound (but not inbound) peers if on an invalid chain.
            // Exempt HB compact block peers. Manual connections are always
            // protected from discouragement.
            if (!via_compact_block && !node_state->m_is_inbound) {
                if (peer) {
                    Misbehaving(*peer, node::MisbehaviorReason::INVALID_BLOCK,
                                message);
                }
                return;
            }
            break;
        }
        case BlockValidationResult::BLOCK_INVALID_HEADER:
        case BlockValidationResult::BLOCK_CHECKPOINT:
        case BlockValidationResult::BLOCK_INVALID_PREV:
            if (peer) {
                Misbehaving(*peer, node::MisbehaviorReason::INVALID_HEADER,
                            message);
            }
            return;
        // Conflicting (but not necessarily invalid) data or different policy:
        case BlockValidationResult::BLOCK_MISSING_PREV:
            if (peer) {
                Misbehaving(*peer, node::MisbehaviorReason::INVALID_HEADER,
                            message);
            }
            return;
        case BlockValidationResult::BLOCK_TIME_FUTURE:
            break;
    }
    if (message != "") {
        LogEvent(BCLog::NET, "peer_validation_feedback",
                 "peer={peer_id}: {reason}")
            .Field(BCLog::LogField::PeerId, nodeid)
            .Field(BCLog::LogField::Reason, message);
    }
}

void PeerManagerImpl::MaybePunishNodeForTx(NodeId nodeid,
                                           const TxValidationState &state,
                                           const std::string &message) {
    PeerRef peer{GetPeerRef(nodeid)};
    switch (state.GetResult()) {
        case TxValidationResult::TX_RESULT_UNSET:
            break;
        // The node is providing invalid data:
        case TxValidationResult::TX_CONSENSUS:
            if (peer) {
                Misbehaving(*peer, node::MisbehaviorReason::INVALID_TX,
                            message);
            }
            return;
        // Conflicting (but not necessarily invalid) data or different policy:
        case TxValidationResult::TX_INPUTS_NOT_STANDARD:
        case TxValidationResult::TX_NOT_STANDARD:
        case TxValidationResult::TX_MISSING_INPUTS:
        case TxValidationResult::TX_PREMATURE_SPEND:
        case TxValidationResult::TX_DUPLICATE:
        case TxValidationResult::TX_CONFLICT:
        case TxValidationResult::TX_CHILD_BEFORE_PARENT:
        case TxValidationResult::TX_MEMPOOL_POLICY:
        case TxValidationResult::TX_NO_MEMPOOL:
        case TxValidationResult::TX_PACKAGE_RECONSIDERABLE:
        case TxValidationResult::TX_AVALANCHE_RECONSIDERABLE:
        case TxValidationResult::TX_UNKNOWN:
            break;
    }
    if (message != "") {
        LogEvent(BCLog::NET, "peer_validation_feedback",
                 "peer={peer_id}: {reason}")
            .Field(BCLog::LogField::PeerId, nodeid)
            .Field(BCLog::LogField::Reason, message);
    }
}

bool PeerManagerImpl::BlockRequestAllowed(const CBlockIndex *pindex) {
    AssertLockHeld(cs_main);
    if (m_chainman.ActiveChain().Contains(pindex)) {
        return true;
    }
    return pindex->IsValid(BlockValidity::SCRIPTS) &&
           (m_chainman.m_best_header != nullptr) &&
           (m_chainman.m_best_header->GetBlockTime() - pindex->GetBlockTime() <
            STALE_RELAY_AGE_LIMIT) &&
           (GetBlockProofEquivalentTime(
                *m_chainman.m_best_header, *pindex, *m_chainman.m_best_header,
                m_chainparams.GetConsensus()) < STALE_RELAY_AGE_LIMIT);
}

std::optional<std::string>
PeerManagerImpl::FetchBlock(const Config &config, NodeId peer_id,
                            const CBlockIndex &block_index) {
    if (m_chainman.m_blockman.LoadingBlocks()) {
        return "Loading blocks ...";
    }

    LOCK(cs_main);

    // Ensure this peer exists and hasn't been disconnected
    CNodeState *state = State(peer_id);
    if (state == nullptr) {
        return "Peer does not exist";
    }

    // Forget about all prior requests
    RemoveBlockRequest(block_index.GetBlockHash(), std::nullopt);

    // Mark block as in-flight
    // If the peer does not send us a block, vBlocksInFlight remains non-empty,
    // causing us to timeout and disconnect.
    if (!BlockRequested(config, peer_id, block_index)) {
        return "Already requested from this peer";
    }

    // Construct message to request the block
    const BlockHash &hash{block_index.GetBlockHash()};
    const std::vector<CInv> invs{CInv(MSG_BLOCK, hash)};

    // Send block request message to the peer
    if (!m_connman.ForNode(peer_id, [this, &invs](CNode *node) {
            this->MakeAndPushMessage(*node, NetMsgType::GETDATA, invs);
            return true;
        })) {
        return "Node not fully connected";
    }

    LogEvent(BCLog::NET, "peer_block_requested",
             "Requesting block {block_hash} from peer={peer_id}")
        .Field(BCLog::LogField::BlockHash, hash)
        .Field(BCLog::LogField::PeerId, peer_id);
    return std::nullopt;
}

std::unique_ptr<PeerManager>
PeerManager::make(CConnman &connman, AddrMan &addrman, BanMan *banman,
                  ChainstateManager &chainman, CTxMemPool &pool,
                  avalanche::Processor *const avalanche, Options opts) {
    return std::make_unique<PeerManagerImpl>(connman, addrman, banman, chainman,
                                             pool, avalanche, opts);
}

PeerManagerImpl::PeerManagerImpl(CConnman &connman, AddrMan &addrman,
                                 BanMan *banman, ChainstateManager &chainman,
                                 CTxMemPool &pool,
                                 avalanche::Processor *const avalanche,
                                 Options opts)
    : m_rng{opts.deterministic_rng},
      m_fee_filter_rounder{CFeeRate{DEFAULT_MIN_RELAY_TX_FEE_PER_KB}, m_rng},
      m_chainparams(chainman.GetParams()), m_connman(connman),
      m_addrman(addrman), m_banman(banman), m_chainman(chainman),
      m_mempool(pool), m_avalanche(avalanche), m_opts{opts},
      m_txrelay_index{opts.txrelay_shortid_bits},
      m_v2_protocol_handler{m_chainman, m_mempool, m_connman, *this},
      m_full_recon{m_chainman, m_mempool, m_connman, *this},
      m_block_messages{opts.block_message_cache_bytes} {
    m_v2_protocol_handler.SetTxRelayEpochProvider(this);
    m_v2_protocol_handler.SetServeUtxoShards(
        gArgs.GetBoolArg("-serveutxoshards", true));
    if (m_opts.parallel_admission) {
        m_tx_admission_queue = std::make_unique<node::TxAdmissionQueue>(
            node::TxAdmissionQueue::Limits{});
        m_tx_admission_running = true;
        m_tx_admission_thread = std::thread(&util::TraceThread, "txadmit",
                                            [this] { ThreadTxAdmission(); });
    }
}

void PeerManagerImpl::StopTxAdmission() {
    if (!m_tx_admission_queue) {
        return;
    }
    {
        // Fence producers before draining their CNode references. A message
        // turn that already observed "running" must finish queueing before
        // we stop; subsequent turns select the serial path.
        LOCK(g_msgproc_mutex);
        m_tx_admission_running = false;
    }
    m_tx_admission_queue->Interrupt();
    if (m_tx_admission_thread.joinable()) {
        m_tx_admission_thread.join();
    }
    // Release the CNode references of everything not handled yet, before
    // CConnman deletes its nodes. The message thread falls back to serial
    // handling from here on.
    m_tx_admission_queue->TakeAll();
    LOCK(m_tx_admission_done_mutex);
    m_tx_admission_done.clear();
}

void PeerManagerImpl::ThreadTxAdmission() {
    const size_t threads =
        m_opts.parallel_admission_threads > 0
            ? size_t(m_opts.parallel_admission_threads)
            : size_t(std::max(1U, std::thread::hardware_concurrency()));
    StagedAdmissionOptions options;
    options.script_threads = threads;
    options.expected_mempool = &m_mempool;
    // Serial handling checks "already have" right before admitting; repeat
    // that check at the commit point (the transaction may have arrived by
    // another route since it was queued).
    options.skip_at_commit =
        [this](const CTransactionRef &tx) EXCLUSIVE_LOCKS_REQUIRED(
            ::cs_main, !m_recent_confirmed_transactions_mutex) {
            AssertLockHeld(::cs_main);
            return AlreadyHaveTx(tx->GetId(), /*include_reconsiderable=*/true);
        };
    while (m_tx_admission_running) {
        std::vector<node::TxAdmissionItem> items =
            m_tx_admission_queue->TakeBatch(TX_ADMISSION_MAX_BATCH,
                                            TX_ADMISSION_IDLE_WAIT);
        if (items.empty()) {
            continue;
        }
        std::vector<CTransactionRef> txs;
        std::vector<size_t> admitted_index(items.size(), SIZE_MAX);
        for (size_t i = 0; i < items.size(); ++i) {
            const auto *sender =
                static_cast<const TxAdmissionSender *>(items[i].owner.get());
            // Like the unread messages of a disconnecting peer.
            if (!sender->node.fDisconnect) {
                admitted_index[i] = txs.size();
                txs.push_back(items[i].tx);
            } else if (auto *metrics = node::GetNodeMetrics()) {
                metrics->mempool_admission_dropped.Inc();
            }
        }
        if (auto *metrics = node::GetNodeMetrics()) {
            const auto stats = m_tx_admission_queue->GetStats();
            metrics->mempool_admission_queue_depth.Set(stats.queued);
            metrics->mempool_admission_queue_bytes.Set(stats.queued_bytes);
        }
        std::vector<std::optional<MempoolAcceptResult>> results;
        if (!txs.empty()) {
            results = AcceptToMemoryPoolStaged(m_chainman, txs, options);
            if (m_opts.tx_admission_verdict_hook) {
                m_opts.tx_admission_verdict_hook(txs);
            }
        }
        {
            LOCK(m_tx_admission_done_mutex);
            for (size_t i = 0; i < items.size(); ++i) {
                TxAdmissionDone done{
                    TxAdmissionDone::Kind::DROPPED,
                    std::static_pointer_cast<TxAdmissionSender>(
                        std::move(items[i].owner)),
                    std::move(items[i].tx), std::nullopt};
                if (admitted_index[i] != SIZE_MAX) {
                    auto &result = results[admitted_index[i]];
                    if (result) {
                        done.kind = TxAdmissionDone::Kind::RESULT;
                        done.result.emplace(std::move(*result));
                    } else {
                        done.kind = TxAdmissionDone::Kind::REPLAY;
                    }
                }
                m_tx_admission_done.push_back(std::move(done));
            }
        }
        m_connman.WakeMessageHandler();
    }
}

bool PeerManagerImpl::QueueTxForAdmission(CNode &pfrom, const PeerRef &peer,
                                          const CTransactionRef &ptx,
                                          bool count_full, bool notify) {
    AssertLockHeld(g_msgproc_mutex);
    const TxId &txid = ptx->GetId();
    if (m_tx_admission_inflight.count(txid)) {
        return false;
    }
    if (!m_tx_admission_queue->HasRoom(pfrom.GetId(), ptx->GetTotalSize(),
                                       count_full)) {
        if (count_full) {
            if (auto *metrics = node::GetNodeMetrics()) {
                metrics->mempool_admission_queue_full.Inc();
            }
        }
        return false;
    }
    if (!PrepareTxAdmission(pfrom, ptx)) {
        return true;
    }
    InflightAdmission &inflight{m_tx_admission_inflight[txid]};
    m_txrelay_index.ForEachEpoch([&](const txrelay::EpochKey &epoch)
                                     EXCLUSIVE_LOCKS_REQUIRED(g_msgproc_mutex) {
        if (inflight.short_id_key_count == inflight.short_id_keys.size()) {
            return;
        }
        const TxId key{txrelay::ShortIdRequestKey(
            epoch.epoch_id, m_txrelay_index.ShortId(epoch, txid))};
        inflight.short_id_keys[inflight.short_id_key_count++] = key;
        auto &entry{m_tx_admission_inflight_shortids[key]};
        if (entry.refs++ == 0) {
            entry.txid = txid;
        }
    });
    ++peer->m_tx_admission_pending;
    // g_msgproc_mutex serializes every producer; only the consumer can
    // change queue capacity after HasRoom, and it can only free space.
    const bool pushed = m_tx_admission_queue->Push(
        node::TxAdmissionItem{pfrom.GetId(), ptx, SteadyClock::now(),
                              std::make_shared<TxAdmissionSender>(pfrom, peer)},
        notify);
    Assert(pushed);
    return true;
}

bool PeerManagerImpl::ProcessTxAdmissionDone() {
    AssertLockHeld(g_msgproc_mutex);
    std::deque<TxAdmissionDone> done;
    {
        LOCK(m_tx_admission_done_mutex);
        done.swap(m_tx_admission_done);
    }
    if (done.empty()) {
        return false;
    }
    std::vector<CTransactionRef> relay_batch;
    relay_batch.reserve(done.size());
    bool any_needs_cs_main = false;
    for (const TxAdmissionDone &d : done) {
        if (d.kind == TxAdmissionDone::Kind::REPLAY ||
            (d.kind == TxAdmissionDone::Kind::RESULT &&
             d.result->m_result_type != MempoolAcceptResult::ResultType::VALID)) {
            any_needs_cs_main = true;
            break;
        }
    }
    const auto now_sec = GetTime<std::chrono::seconds>();
    auto handle_done_item = [&](TxAdmissionDone &d, bool cs_main_held)
        EXCLUSIVE_LOCKS_REQUIRED(g_msgproc_mutex, !m_peer_mutex,
                                 !m_recent_confirmed_transactions_mutex)
        NO_THREAD_SAFETY_ANALYSIS {
        CNode &node = d.sender->node;
        Peer &peer = *d.sender->peer;
        switch (d.kind) {
            case TxAdmissionDone::Kind::RESULT:
                if (d.result->m_result_type ==
                    MempoolAcceptResult::ResultType::VALID) {
                    ProcessValidTx(node.GetId(), d.tx, &relay_batch);
                    node.m_last_tx_time = now_sec;
                } else {
                    Assert(cs_main_held);
                    FinishTxAdmission(node, peer, d.tx, *d.result, &relay_batch);
                }
                break;
            case TxAdmissionDone::Kind::REPLAY:
                Assert(cs_main_held);
                if (PrepareTxAdmission(node, d.tx)) {
                    const MempoolAcceptResult result =
                        m_chainman.ProcessTransaction(d.tx);
                    FinishTxAdmission(node, peer, d.tx, result, &relay_batch);
                }
                break;
            case TxAdmissionDone::Kind::DROPPED:
                break;
        }
        if (const auto it{m_tx_admission_inflight.find(d.tx->GetId())};
            it != m_tx_admission_inflight.end()) {
            for (size_t i = 0; i < it->second.short_id_key_count; ++i) {
                const auto entry{m_tx_admission_inflight_shortids.find(
                    it->second.short_id_keys[i])};
                if (entry != m_tx_admission_inflight_shortids.end() &&
                    --entry->second.refs == 0) {
                    m_tx_admission_inflight_shortids.erase(entry);
                }
            }
            m_tx_admission_inflight.erase(it);
        }
        Assume(peer.m_tx_admission_pending > 0);
        --peer.m_tx_admission_pending;
    };
    if (!any_needs_cs_main) {
        for (TxAdmissionDone &d : done) {
            handle_done_item(d, /*cs_main_held=*/false);
        }
    } else {
        const auto waiting = SteadyClock::now();
        LOCK(cs_main);
        node::AdmissionLockTimer timer(waiting);
        for (TxAdmissionDone &d : done) {
            handle_done_item(d, /*cs_main_held=*/true);
        }
    }
    if (!relay_batch.empty()) {
        RelayTransactionBatch(relay_batch, /*is_local=*/false);
    }
    return true;
}

void PeerManagerImpl::StartScheduledTasks(CScheduler &scheduler) {
    // Stale tip checking and peer eviction are on two different timers, but we
    // don't want them to get out of sync due to drift in the scheduler, so we
    // combine them in one function and schedule at the quicker (peer-eviction)
    // timer.
    static_assert(
        EXTRA_PEER_CHECK_INTERVAL < STALE_CHECK_INTERVAL,
        "peer eviction timer should be less than stale tip check timer");
    scheduler.scheduleEvery(
        [this]() {
            this->CheckForStaleTipAndEvictPeers();
            return true;
        },
        std::chrono::seconds{EXTRA_PEER_CHECK_INTERVAL});

    // schedule next run for 10-15 minutes in the future
    const auto reattemptBroadcastInterval =
        10min + FastRandomContext().randrange<std::chrono::milliseconds>(5min);
    scheduler.scheduleFromNow([&] { ReattemptInitialBroadcast(scheduler); },
                              reattemptBroadcastInterval);

    // Update the avalanche statistics on a schedule
    scheduler.scheduleEvery(
        [this]() {
            UpdateAvalancheStatistics();
            return true;
        },
        AVALANCHE_STATISTICS_REFRESH_PERIOD);

    ScheduleRelayTick(scheduler);

    // schedule next run for 2-5 minutes in the future
    const auto avalanchePeriodicNetworkingInterval =
        2min + FastRandomContext().randrange<std::chrono::milliseconds>(3min);
    scheduler.scheduleFromNow([&] { AvalanchePeriodicNetworking(scheduler); },
                              avalanchePeriodicNetworkingInterval);
}

void PeerManagerImpl::ScheduleRelayTick(CScheduler &scheduler) {
    // Run just after the next tick boundary, so that the message handler
    // finds the tick elapsed when it calls SendMessages.
    const auto now{RelayTickNow()};
    const auto delay{NextRelayTick(now, m_opts.txrelay_tick) - now + 100us};
    scheduler.scheduleFromNow(
        [this, &scheduler] {
            bool wake{m_txrelay_wake.exchange(false, std::memory_order_relaxed)};
            auto deadline{m_full_recon_wake.load(std::memory_order_relaxed)};
            if (deadline <= RelayTickNow().count() &&
                m_full_recon_wake.compare_exchange_strong(
                    deadline, std::numeric_limits<int64_t>::max(), std::memory_order_relaxed)) {
                wake = true;
            }
            if (wake) m_connman.WakeMessageHandler();
            ScheduleRelayTick(scheduler);
        },
        std::chrono::ceil<std::chrono::milliseconds>(delay));
}

/**
 * Evict orphan txn pool entries based on a newly connected
 * block, remember the recently confirmed transactions, and delete tracked
 * announcements for them. Also save the time of the last tip update and
 * possibly reduce dynamic block stalling timeout.
 */
void PeerManagerImpl::BlockConnected(
    ChainstateRole role, const std::shared_ptr<const CBlock> &pblock,
    const CBlockIndex *pindex) {
    // Update this for all chainstate roles so that we don't mistakenly see
    // peers helping us do background IBD as having a stale tip.
    m_last_tip_update = GetTime<std::chrono::seconds>();

    // In case the dynamic timeout was doubled once or more, reduce it slowly
    // back to its default value
    auto stalling_timeout = m_block_stalling_timeout.load();
    Assume(stalling_timeout >= BLOCK_STALLING_TIMEOUT_DEFAULT);
    if (stalling_timeout != BLOCK_STALLING_TIMEOUT_DEFAULT) {
        const auto new_timeout =
            std::max(std::chrono::duration_cast<std::chrono::seconds>(
                         stalling_timeout * 0.85),
                     BLOCK_STALLING_TIMEOUT_DEFAULT);
        if (m_block_stalling_timeout.compare_exchange_strong(stalling_timeout,
                                                             new_timeout)) {
            LogDebug(BCLog::NET, "Decreased stalling timeout to %d seconds\n",
                     count_seconds(new_timeout));
        }
    }

    // The following tasks can be skipped since we don't maintain a mempool for
    // the ibd/background chainstate.
    if (role == ChainstateRole::BACKGROUND) {
        return;
    }
    m_mempool.withOrphanage([&pblock](TxOrphanage &orphanage) {
        orphanage.EraseForBlock(*pblock);

        for (const CTransactionRef &ptx : pblock->vtx) {
            // Reconsider potential child transactions.
            orphanage.AddChildrenToWorkSet(*ptx);
        }
    });
    m_mempool.withConflicting([&pblock](TxConflicting &conflicting) {
        conflicting.EraseForBlock(*pblock);
    });

    {
        LOCK(m_recent_confirmed_transactions_mutex);
        for (const CTransactionRef &ptx : pblock->vtx) {
            m_recent_confirmed_transactions.insert(ptx->GetId());
        }
        if (!pblock->vtx.empty()) {
            m_has_recent_confirmed_transactions.store(
                true, std::memory_order_relaxed);
        }
    }
    if (TxRequestSize() > 0) {
        LOCK(cs_txrequest);
        for (const auto &ptx : pblock->vtx) {
            m_txrequest.ForgetInvId(ptx->GetId());
        }
    }
}

void PeerManagerImpl::BlockDisconnected(
    const std::shared_ptr<const CBlock> &block, const CBlockIndex *pindex) {
    // To avoid relay problems with transactions that were previously
    // confirmed, clear our filter of recently confirmed transactions whenever
    // there's a reorg.
    // This means that in a 1-block reorg (where 1 block is disconnected and
    // then another block reconnected), our filter will drop to having only one
    // block's worth of transactions in it, but that should be fine, since
    // presumably the most common case of relaying a confirmed transaction
    // should be just after a new block containing it is found.
    LOCK(m_recent_confirmed_transactions_mutex);
    m_recent_confirmed_transactions.reset();
    m_has_recent_confirmed_transactions.store(false, std::memory_order_relaxed);
}

/**
 * Maintain state about the best-seen block and fast-announce a compact block
 * to compatible peers.
 */
void PeerManagerImpl::NewPoWValidBlock(
    const CBlockIndex *pindex, const std::shared_ptr<const CBlock> &pblock) {
    std::shared_ptr<const CBlockHeaderAndShortTxIDs> pcmpctblock =
        std::make_shared<const CBlockHeaderAndShortTxIDs>(
            *pblock, FastRandomContext().rand64());

    LOCK(cs_main);

    if (pindex->nHeight <= m_highest_fast_announce) {
        return;
    }
    m_highest_fast_announce = pindex->nHeight;

    BlockHash hashBlock(pblock->GetHash());
    const std::shared_future<CSerializedNetMsg> lazy_ser{
        std::async(std::launch::deferred, [&] {
            return NetMsg::Make(NetMsgType::CMPCTBLOCK, *pcmpctblock);
        })};
    const bool is_v2_sealed_candidate = !pblock->vtx.empty();
    const std::shared_future<CSerializedNetMsg> lazy_sealed_ser{
        std::async(std::launch::deferred, [&] {
            return NetMsg::Make(NetMsgType::SEALEDHEADER, SealedHeader(*pblock));
        })};

    {
        LOCK(m_most_recent_block_mutex);
        m_most_recent_block_hash = hashBlock;
        m_most_recent_block = pblock;
        m_most_recent_compact_block = pcmpctblock;
        m_most_recent_block_txs.reset();
    }

    const auto announce_views{m_v2_protocol_handler.GetPeerAnnounceViews()};
    m_connman.ForEachNode(
        [this, pindex, &lazy_ser, &lazy_sealed_ser, is_v2_sealed_candidate,
         &hashBlock, &announce_views](CNode *pnode)
            EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
                AssertLockHeld(::cs_main);

                if (pnode->GetCommonVersion() < INVALID_CB_NO_BAN_VERSION ||
                    pnode->fDisconnect) {
                    return;
                }
                const auto view_it{announce_views.find(pnode->GetId())};
                const lotus::v2::net::V2PeerProtocolHandler::PeerAnnounceView view{
                    view_it != announce_views.end()
                        ? view_it->second
                        : lotus::v2::net::V2PeerProtocolHandler::PeerAnnounceView{}};
                if (view.last_known_block) {
                    UpdateBlockAvailability(pnode->GetId(),
                                            *view.last_known_block);
                }
                ProcessBlockAvailability(pnode->GetId());
                CNodeState &state = *State(pnode->GetId());
                if (is_v2_sealed_candidate &&
                    gArgs.GetBoolArg("-highbandwidthtx", false) &&
                    view.high_bandwidth &&
                    !PeerHasHeader(&state, pindex) &&
                    (PeerHasHeader(&state, pindex->pprev) ||
                     (pindex->pprev && pindex->pprev->pprev == nullptr))) {
                    LogDebug(BCLog::NET,
                             "%s sending sealedheader %s to peer=%d\n",
                             "PeerManager::NewPoWValidBlock",
                             hashBlock.ToString(), pnode->GetId());

                    const CSerializedNetMsg &ser_sealed{lazy_sealed_ser.get()};
                    PushMessage(*pnode, ser_sealed.Copy());
                    state.pindexBestHeaderSent = pindex;
                    return;
                }
                // If the peer has, or we announced to them the previous block
                // already, but we don't think they have this one, go ahead and
                // announce it.
                if (state.m_requested_hb_cmpctblocks &&
                    !PeerHasHeader(&state, pindex) &&
                    PeerHasHeader(&state, pindex->pprev)) {
                    LogDebug(BCLog::NET,
                             "%s sending header-and-ids %s to peer=%d\n",
                             "PeerManager::NewPoWValidBlock",
                             hashBlock.ToString(), pnode->GetId());

                    const CSerializedNetMsg &ser_cmpctblock{lazy_ser.get()};
                    PushMessage(*pnode, ser_cmpctblock.Copy());
                    state.pindexBestHeaderSent = pindex;
                }
            });
}

/**
 * Update our best height and announce any block hashes which weren't previously
 * in m_chainman.ActiveChain() to our peers.
 */
void PeerManagerImpl::UpdatedBlockTip(const CBlockIndex *pindexNew,
                                      const CBlockIndex *pindexFork,
                                      bool fInitialDownload) {
    // Previously rejected transactions might be valid on the new tip, e.g. due
    // to a nLockTime'd tx becoming valid, or a double-spend. Give them a second
    // chance.
    {
        LOCK(m_recent_rejects_mutex);
        m_recent_rejects.reset();
        m_recent_rejects_package_reconsiderable.reset();
        m_has_recent_rejects.store(false, std::memory_order_relaxed);
        m_has_recent_rejects_reconsiderable.store(false,
                                                  std::memory_order_relaxed);
    }
    SetBestHeight(pindexNew->nHeight);
    SetServiceFlagsIBDCache(!fInitialDownload);

    // Don't relay inventory during initial block download.
    if (fInitialDownload) {
        return;
    }

    // A new tip is a new short-id epoch (new key).
    if (m_opts.txrelay_shortids) {
        UpdateRelayEpochTo(pindexNew->GetBlockHash(), pindexNew->nHeight);
    }

    // Find the hashes of all blocks that weren't previously in the best chain.
    std::vector<BlockHash> vHashes;
    const CBlockIndex *pindexToAnnounce = pindexNew;
    while (pindexToAnnounce != pindexFork) {
        vHashes.push_back(pindexToAnnounce->GetBlockHash());
        pindexToAnnounce = pindexToAnnounce->pprev;
        if (vHashes.size() == MAX_BLOCKS_TO_ANNOUNCE) {
            // Limit announcements in case of a huge reorganization. Rely on the
            // peer's synchronization mechanism in that case.
            break;
        }
    }

    {
        LOCK(m_peer_mutex);
        for (auto &it : m_peer_map) {
            Peer &peer = *it.second;
            LOCK(peer.m_block_inv_mutex);
            for (const BlockHash &hash : reverse_iterate(vHashes)) {
                if (m_v2_protocol_handler.PeerKnowsBlock(peer.m_id, hash)) {
                    continue;
                }
                peer.m_blocks_for_headers_relay.push_back(hash);
            }
        }
    }

    m_connman.WakeMessageHandler();
}

/**
 * Handle invalid block rejection and consequent peer banning, maintain which
 * peers announce compact blocks.
 */
void PeerManagerImpl::BlockChecked(const CBlock &block,
                                   const BlockValidationState &state) {
    LOCK(cs_main);

    const BlockHash hash = block.GetHash();
    std::map<BlockHash, std::pair<NodeId, bool>>::iterator it =
        mapBlockSource.find(hash);

    // If the block failed validation, we know where it came from and we're
    // still connected to that peer, maybe punish.
    if (state.IsInvalid() && it != mapBlockSource.end() &&
        State(it->second.first)) {
        MaybePunishNodeForBlock(/*nodeid=*/it->second.first, state,
                                /*via_compact_block=*/!it->second.second);
    }
    // Check that:
    // 1. The block is valid
    // 2. We're not in initial block download
    // 3. This is currently the best block we're aware of. We haven't updated
    //    the tip yet so we have no way to check this directly here. Instead we
    //    just check that there are currently no other blocks in flight.
    else if (state.IsValid() && !m_chainman.IsInitialBlockDownload() &&
             mapBlocksInFlight.count(hash) == mapBlocksInFlight.size()) {
        if (it != mapBlockSource.end()) {
            MaybeSetPeerAsAnnouncingHeaderAndIDs(it->second.first);
        }
    }

    if (it != mapBlockSource.end()) {
        mapBlockSource.erase(it);
    }
}

//////////////////////////////////////////////////////////////////////////////
//
// Messages
//

bool PeerManagerImpl::AlreadyHaveTx(const TxId &txid,
                                    bool include_reconsiderable) {
    if (m_mempool.exists(txid)) {
        return true;
    }

    if (m_mempool.HasOrphans() &&
        m_mempool.withOrphanage([&txid](const TxOrphanage &orphanage) {
            return orphanage.HaveTx(txid);
        })) {
        return true;
    }

    if (m_mempool.HasConflicting() &&
        m_mempool.withConflicting([&txid](const TxConflicting &conflicting) {
            return conflicting.HaveTx(txid);
        })) {
        return true;
    }

    if (m_has_recent_confirmed_transactions.load(std::memory_order_relaxed)) {
        LOCK(m_recent_confirmed_transactions_mutex);
        if (m_recent_confirmed_transactions.contains(txid)) {
            return true;
        }
    }

    if (m_has_recent_rejects.load(std::memory_order_relaxed) ||
        m_has_recent_rejects_reconsiderable.load(std::memory_order_relaxed)) {
        LOCK(m_recent_rejects_mutex);
        if (include_reconsiderable &&
            m_has_recent_rejects_reconsiderable.load(
                std::memory_order_relaxed) &&
            m_recent_rejects_package_reconsiderable.contains(txid)) {
            return true;
        }
        if (m_has_recent_rejects.load(std::memory_order_relaxed) &&
            m_recent_rejects.contains(txid)) {
            return true;
        }
    }

    return false;
}

bool PeerManagerImpl::AlreadyHaveBlock(const BlockHash &block_hash) {
    return m_chainman.m_blockman.LookupBlockIndex(block_hash) != nullptr;
}

bool PeerManagerImpl::AlreadyHaveProof(const avalanche::ProofId &proofid) {
    if (!Assume(m_avalanche)) {
        return false;
    }

    auto localProof = m_avalanche->getLocalProof();
    if (localProof && localProof->getId() == proofid) {
        return true;
    }

    return m_avalanche->withPeerManager([&proofid](avalanche::PeerManager &pm) {
        return pm.exists(proofid) || pm.isInvalid(proofid);
    });
}

void PeerManagerImpl::SendPings() {
    LOCK(m_peer_mutex);
    for (auto &it : m_peer_map) {
        it.second->m_ping_queued = true;
    }
}

void PeerManagerImpl::RelayTransaction(const TxId &txid) {
    const bool local = m_mempool.IsUnbroadcastTx(txid);
    // Index the short id now, so that an announcement of this transaction
    // arriving before the next tick is recognised as known.
    m_txrelay_index.Add(txid, GetTime<std::chrono::microseconds>());
    // The transaction may have left the mempool already, in which case the
    // removal has been and gone and nothing else would take it back out. Checking
    // after the add means a removal from here on still reaches the index. The
    // queue needs no such care: selection looks each entry up before sending.
    if (!m_mempool.exists(txid)) {
        m_txrelay_index.Remove(txid);
    }
    const auto queued{RelayTickNow()};
    WITH_LOCK(m_relay_queue_mutex,
              m_relay_queue.push_back({txid, local, queued}));
    m_txrelay_wake.store(true, std::memory_order_relaxed);
    if (queued >= m_next_relay_drain.load(std::memory_order_relaxed)) {
        m_connman.WakeMessageHandler();
    }
}

size_t PeerManagerImpl::RelayStalled(std::span<const TxId> txids) {
    using EntryFacts = txrelay::RelayInventoryQueue::EntryFacts;
    struct Due {
        TxId txid;
        uint64_t rank;
        EntryFacts facts;
    };
    const auto index_now{GetTime<std::chrono::microseconds>()};
    const uint64_t removal_seq{m_mempool.GetRemovalSequence()};
    std::vector<Due> due;
    due.reserve(txids.size());
    {
        RCULock lock;
        for (const TxId &txid : txids) {
            m_mempool.withEntry(txid, [&](const CTxMemPoolEntry &entry) {
                due.push_back({txid, entry.GetEntryId(),
                               EntryFacts{entry.GetFee(),
                                          static_cast<uint32_t>(entry.GetTxSize()),
                                          removal_seq}});
            });
        }
    }
    if (due.empty()) return 0;
    for (const Due &item : due) {
        m_txrelay_index.Add(item.txid, index_now);
        if (!m_mempool.exists(item.txid)) m_txrelay_index.Remove(item.txid);
    }
    std::vector<PeerRef> peers;
    {
        LOCK(m_peer_mutex);
        peers.reserve(m_peer_map.size());
        for (const auto &[id, peer] : m_peer_map) peers.push_back(peer);
    }
    size_t announced{0};
    for (const PeerRef &peer : peers) {
        auto *relay{peer->GetTxRelay()};
        if (!relay) continue;
        LOCK(relay->m_tx_inventory_mutex);
        if (!relay->m_relay_ready ||
            !WITH_LOCK(relay->m_bloom_filter_mutex, return relay->m_relay_txs)) {
            continue;
        }
        for (const Due &item : due) {
            if (relay->m_tx_inventory_known_filter.contains(item.txid)) continue;
            relay->m_tx_inventory_to_send.SetRank(item.txid, item.rank, item.facts);
            ++announced;
        }
    }
    if (announced > 0) {
        m_txrelay_wake.store(true, std::memory_order_relaxed);
        m_connman.WakeMessageHandler();
    }
    return announced;
}

void PeerManagerImpl::RelayTransactionBatch(
    std::span<const CTransactionRef> txs, std::optional<bool> is_local) {
    if (txs.empty()) {
        return;
    }
    std::vector<bool> local(txs.size(), is_local.value_or(false));
    if (!is_local.has_value()) {
        for (size_t i = 0; i < txs.size(); ++i) {
            if (txs[i]) {
                local[i] = m_mempool.IsUnbroadcastTx(txs[i]->GetId());
            }
        }
    }
    const auto now{GetTime<std::chrono::microseconds>()};
    m_txrelay_index.AddBatch(txs, now);
    // As in RelayTransaction: a batch member can be evicted while the batch is
    // being admitted, and must not stay indexed.
    for (const auto &tx : txs) {
        if (tx && !m_mempool.exists(tx->GetId())) {
            m_txrelay_index.Remove(tx->GetId());
        }
    }
    const auto queued{RelayTickNow()};
    {
        LOCK(m_relay_queue_mutex);
        m_relay_queue.reserve(m_relay_queue.size() + txs.size());
        for (size_t i = 0; i < txs.size(); ++i) {
            if (txs[i]) {
                m_relay_queue.push_back({txs[i]->GetId(), local[i], queued});
            }
        }
    }
    m_txrelay_wake.store(true, std::memory_order_relaxed);
    if (queued >= m_next_relay_drain.load(std::memory_order_relaxed)) {
        m_connman.WakeMessageHandler();
    }
}

size_t TxRelayFanout(size_t relay_peers, size_t fanout_min, double fanout_pct,
                     size_t fanout_max) noexcept {
    fanout_max = std::max(fanout_max, fanout_min);
    // The epsilon keeps e.g. 0.1 x 30 = 3.0000000000000004 at 3.
    const double scaled{
        std::ceil(std::max(0.0, fanout_pct) * double(relay_peers) - 1e-9)};
    const size_t k{scaled >= double(fanout_max) ? fanout_max : size_t(scaled)};
    return std::clamp(std::max(fanout_min, k), fanout_min, fanout_max);
}

void PeerManagerImpl::UpdateRelayEpoch() {
    BlockHash tip;
    int height;
    {
        LOCK(::cs_main);
        const CBlockIndex *tip_index{m_chainman.ActiveTip()};
        if (!tip_index) {
            return;
        }
        tip = tip_index->GetBlockHash();
        height = tip_index->nHeight;
    }
    UpdateRelayEpochTo(tip, height);
}

void PeerManagerImpl::UpdateRelayEpochTo(const BlockHash &tip, int height) {
    if (const auto current{m_txrelay_index.Current()};
        current && current->epoch_id == uint256{tip}) {
        return;
    }
    // Snapshot only after the index starts tracking concurrent mutations.
    m_txrelay_index.SetEpoch(txrelay::MakeEpochKey(tip, uint64_t(height)), [&] {
        txrelay::TxRelayIndex::Snapshot txs;
        LOCK(m_mempool.cs);
        txs.reserve(m_mempool.mapTx.size());
        for (const auto &entry : m_mempool.mapTx) {
            txs.emplace_back(entry->GetTx().GetId(),
                             std::chrono::microseconds{entry->GetTime()});
        }
        return txs;
    });
}

uint64_t PeerManagerImpl::ShortIdFor(const Peer &peer, const TxId &txid,
                                     const txrelay::EpochKey &epoch) const {
    // NOTE: Announcement short ids use the per-epoch key shared with set
    // reconciliation (DeriveEpochSipHashKey), so one mempool index serves both.
    // Someone who knows the epoch key can grind a transaction whose short id
    // collides with another's (~2^32 SipHash operations); a peer that has one
    // then skips the other until an Avalanche poll or a block requests it by
    // full id. That delays one transaction; it does not lose it.
    // TODO: If collisions show up in practice (txrelay_shortid_collision_total,
    // or a stuck transaction traced to a collision), add per-connection salted
    // short ids, as compact blocks do. The epoch_id field in invshort leaves
    // room for a per-link key mode without changing the message format.
    (void)peer;
    return m_txrelay_index.ShortId(epoch, txid);
}

uint64_t PeerManagerImpl::FetchableSequence(NodeId peer_id) const {
    const PeerRef peer = GetPeerRef(peer_id);
    if (!peer) {
        return 0;
    }
    const auto *tx_relay = peer->GetTxRelay();
    if (!tx_relay) {
        return 0;
    }
    return WITH_LOCK(tx_relay->m_tx_inventory_mutex,
                     return tx_relay->m_last_inv_sequence);
}

void PeerManagerImpl::FilterFetchableTxs(
    NodeId peer_id, std::vector<CTransactionRef> &txs) const {
    const uint64_t fetchable{FetchableSequence(peer_id)};
    std::erase_if(txs, [&](const CTransactionRef &tx) {
        const auto entry{m_mempool.getEntry(tx->GetId())};
        return !entry || entry->GetSequence() >= fetchable;
    });
}

std::vector<CTransactionRef> PeerManagerImpl::ResolveRelayShortIds(
    const uint256 &context_id, const std::vector<uint64_t> &short_ids,
    NodeId peer_id) const {
    // Only what this peer could fetch by getdata (see FilterFetchableTxs).
    const uint64_t fetchable{FetchableSequence(peer_id)};
    std::vector<TxId> txids;
    txids.reserve(short_ids.size());
    for (const uint64_t short_id : short_ids) {
        m_txrelay_index.Find(context_id, short_id, &txids);
    }
    std::vector<CTransactionRef> txs;
    txs.reserve(txids.size());
    {
        RCULock lock;
        for (const TxId &txid : txids) {
            m_mempool.withEntry(txid, [&](const CTxMemPoolEntry &entry) {
                if (entry.GetSequence() < fetchable) {
                    txs.push_back(entry.GetSharedTx());
                }
            });
        }
    }
    // A peer fetched them: they have been broadcast (as for getdata).
    // Publish the completed batch before returning it to the peer, rather
    // than cloning the immutable snapshot once for every fetched transaction.
    if (m_mempool.GetUnbroadcastTxCount() > 0) {
        LOCK(m_mempool.cs);
        CTxMemPool::ScopedSnapshotDefer defer(m_mempool);
        for (const auto &tx : txs) {
            m_mempool.RemoveUnbroadcastTx(tx->GetId());
        }
    }
    return txs;
}

std::optional<std::vector<CTransactionRef>>
PeerManagerImpl::RelayReconSet(const uint256 &context_id) const {
    if (!m_txrelay_index.FindEpoch(context_id)) {
        return std::nullopt;
    }
    // Leave out the newest transactions (two intervals): they are usually
    // still on their way to the peer by announcement, and would only be
    // differences that cost bucket drill-down.
    const auto now{GetTime<std::chrono::microseconds>()};
    const auto since = now - std::chrono::microseconds{m_opts.txrecon_window};
    const auto until =
        now - 2 * std::chrono::microseconds{m_opts.txrecon_interval};
    const auto candidates = m_txrelay_index.PinAdmittedSince(since, until);
    const auto snapshot = node::GetGlobalSnapshotPublisher().Load();
    std::vector<CTransactionRef> txs;
    txs.reserve(lotus::v2::net::V2PeerProtocolHandler::MAX_SCOPED_TXS);
    if (snapshot && snapshot->mempool_valid &&
        snapshot->mempool_ptr == &m_mempool && snapshot->entry_tree) {
        // Candidate radix order is the same numeric TxId order used by
        // NormalizeCtorTxList. Resolve membership against one pinned live
        // view, outside both index and mempool mutexes, and cap only AFTER
        // checking eligibility. Stale index callbacks cannot hide a later
        // valid candidate by consuming an early slot in the limit.
        candidates->forEachLeaf([&](const auto &candidate) {
            const auto entry = snapshot->entry_tree->getWithinReadSection(
                Uint256RadixKey(candidate->txid));
            if (entry && entry->entry.tx && !entry->entry.tx->IsNull() &&
                !entry->entry.tx->IsCoinBase()) {
                txs.push_back(entry->entry.tx);
            }
            return txs.size() <
                   lotus::v2::net::V2PeerProtocolHandler::MAX_SCOPED_TXS;
        });
        return txs;
    }
    // Initialization/test fallback: preserve the original live-pool check
    // when no published entry tree exists. Normal node operation uses the
    // immutable views above.
    std::vector<TxId> ids;
    candidates->forEachLeaf([&](const auto &candidate) {
        ids.push_back(candidate->txid);
        return true;
    });
    LOCK(m_mempool.cs);
    for (const auto &txid : ids) {
        if (auto tx = m_mempool.get(txid)) {
            if (!tx->IsNull() && !tx->IsCoinBase()) {
                txs.push_back(std::move(tx));
                if (txs.size() ==
                    lotus::v2::net::V2PeerProtocolHandler::MAX_SCOPED_TXS)
                    break;
            }
        }
    }
    return txs;
}

void PeerManagerImpl::MaybeReconcile() {
    if (m_opts.txrecon_interval <= 0ms || !m_opts.txrelay_shortids) {
        return;
    }
    const auto tick_now{RelayTickNow()};
    if (tick_now < m_next_recon) {
        return;
    }
    m_next_recon = tick_now + m_opts.txrecon_interval;
    if (m_chainman.IsInitialBlockDownload()) {
        return;
    }
    const auto epoch{m_txrelay_index.Current()};
    if (!epoch) {
        return;
    }
    // Two Snowstorm nodes reconcile through Snowstorm, so live sync between
    // them is off while it is on for the tip. Off, the ordinary policy runs,
    // live sync included.
    const auto *snowstorm_host{node::GetSnowstorm()};
    const bool snowstorm{snowstorm_host && snowstorm_host->IsOnForTip()};
    // Next negotiating peer after the last one, by id (round robin).
    NodeId next{-1};
    {
        LOCK(m_peer_mutex);
        NodeId first{-1};
        for (const auto &[id, peer] : m_peer_map) {
            if (!(peer->m_txrelay_features & txrelay::TXRELAY_RECON) ||
                (peer->m_txrelay_features & txrelay::TXRELAY_FULL_MEMPOOL) ||
                (snowstorm &&
                 (peer->m_txrelay_features & txrelay::TXRELAY_SNOWSTORM))) {
                continue;
            }
            if (first < 0) {
                first = id;
            }
            if (id > m_last_recon_peer) {
                next = id;
                break;
            }
        }
        if (next < 0) {
            next = first;
        }
    }
    if (next < 0) {
        return;
    }
    m_last_recon_peer = next;
    const auto summary{m_v2_protocol_handler.BuildSyncSummary(
        lotus::v2::net::ReconScope::LIVE_MEMPOOL, epoch->epoch_id, epoch->k0,
        epoch->k1, next)};
    uint64_t window{0};
    for (const auto &bucket : summary.buckets) {
        window += bucket.count;
    }
    // Nothing admitted in the window: the peer cannot be missing anything
    // from us.
    if (window > 0) {
        m_connman.ForNode(next, [&](CNode *node) {
            if (!node->fSuccessfullyConnected || node->fDisconnect) {
                return false;
            }
            MakeAndPushMessage(*node, NetMsgType::MERKLIXSYNC, summary);
            return true;
        });
        if (auto *m{node::GetNodeMetrics()}) {
            m->txrelay_recon_rounds.Inc();
        }
        LogEvent(BCLog::TXRELAY, "peer_recon_summary_sent",
                 "reconciliation summary of {count} transactions to "
                 "peer={peer_id}")
            .Field(BCLog::LogField::PeerId, next)
            .Field(BCLog::LogField::Count, window);
    }
    // Window entries older than the window are no longer needed.
    m_txrelay_index.PruneWindow(
        GetTime<std::chrono::microseconds>() -
        2 * std::chrono::microseconds{m_opts.txrecon_window});
}

std::vector<CTransactionRef> PeerManagerImpl::FilterRequestedShortTxResponse(
    NodeId peer_id, const uint256 &epoch_id,
    std::span<const CTransactionRef> txs, bool allow_unsolicited) {
    AssertLockHeld(g_msgproc_mutex);
    const auto epoch{m_txrelay_index.FindEpoch(epoch_id)};
    std::vector<CTransactionRef> selected;
    if (!epoch ||
        txs.size() > lotus::v2::net::ShortTxResponse::MAX_TXS) {
        return selected;
    }
    if (allow_unsolicited) {
        selected.assign(txs.begin(), txs.end());
        return selected;
    }
    selected.reserve(txs.size());
    // A wire response is bounded to 4096 bodies by the handler. Lookup is
    // O(log(requests)) per body; no growing request/window scan or copy.
    LOCK(cs_txrequest);
    for (const auto &tx : txs) {
        const auto short_id{m_txrelay_index.ShortId(*epoch, tx->GetId())};
        if (m_txrequest.IsRequested(
                peer_id, TxId{txrelay::ShortIdRequestKey(epoch_id, short_id)})) {
            selected.push_back(tx);
        }
    }
    return selected;
}

void PeerManagerImpl::ProcessShortTxResponse(
    CNode &node, std::span<const CTransactionRef> txs) {
    AssertLockHeld(g_msgproc_mutex);
    PeerRef peer{GetPeerRef(node.GetId())};
    if (!peer || RejectIncomingTxs(node) ||
        m_chainman.IsInitialBlockDownload()) {
        return;
    }
    const bool force_relay = node.HasPermission(NetPermissionFlags::ForceRelay);
    // The handler already checked response bounds and request eligibility.
    // Use the same bounded admission/verdict path as ordinary TX messages.
    constexpr size_t retained_limit = 64U << 20;
    size_t retained_bytes{0};
    for (const auto &tx : txs) {
        if (!tx) continue;
        if (!force_relay && m_mempool.exists(tx->GetId())) {
            continue;
        }
        const size_t bytes = tx->GetTotalSize();
        if (bytes > retained_limit - retained_bytes) {
            retained_bytes = retained_limit + 1;
            break;
        }
        retained_bytes += bytes;
    }
    auto reservation = m_tx_admission_running.load()
        ? m_tx_admission_retained_budget.TryReserve(retained_bytes)
        : std::nullopt;
    // Reserve before queueing anything. If the extra retention budget is full,
    // process this already-decoded response serially, retaining no extra FIFO.
    if (reservation) {
        peer->m_tx_admission_held_budgets.push_back(std::move(*reservation));
        for (const auto &tx : txs) {
            if (tx) AddKnownTx(*peer, tx->GetId());
        }
        bool any_queued = false;
        for (const auto &tx : txs) {
            if (!tx) continue;
            if (!force_relay && m_mempool.exists(tx->GetId())) {
                PrepareTxAdmission(node, tx);
                continue;
            }
            if (!peer->m_tx_admission_held_txs.empty() ||
                !QueueTxForAdmission(node, peer, tx, /*count_full=*/true,
                                     /*notify=*/false)) {
                peer->m_tx_admission_held_txs.push_back(tx);
            } else {
                any_queued = true;
            }
        }
        // The primary queue accounts queued bodies. Keep the conservative
        // whole-response reservation until all additional held bodies drain.
        if (peer->m_tx_admission_held_txs.empty()) {
            peer->m_tx_admission_held_budgets.clear();
        }
        if (any_queued) {
            m_tx_admission_queue->Notify();
        }
        return;
    }
    // Serial control: orphan handling, 1p1c, reject caches and relay apply.
    std::vector<CTransactionRef> relay_batch;
    relay_batch.reserve(txs.size());
    for (const auto &tx : txs) {
        ProcessSingleTx(node, *peer, tx, /*precomputed=*/nullptr,
                        /*measure_lock=*/true, &relay_batch);
    }
    if (!relay_batch.empty()) {
        RelayTransactionBatch(relay_batch, /*is_local=*/false);
    }
}

void PeerManagerImpl::ForgetShortIdRequests(const TxId &txid) {
    if (TxRequestSize() == 0) {
        return;
    }
    LOCK(cs_txrequest);
    if (m_txrequest.Size() == 0) {
        return;
    }
    m_txrelay_index.ForEachEpoch(
        [&](const txrelay::EpochKey &epoch)
            EXCLUSIVE_LOCKS_REQUIRED(cs_txrequest) {
            m_txrequest.ForgetInvId(TxId{txrelay::ShortIdRequestKey(
                epoch.epoch_id, m_txrelay_index.ShortId(epoch, txid))});
        });
}

void PeerManagerImpl::MaybeDrainRelayQueue() {
    const auto tick_now{RelayTickNow()};
    const auto next_drain{m_next_relay_drain.load(std::memory_order_relaxed)};
    if (tick_now < next_drain) {
        return;
    }
    const bool late{next_drain > 0us &&
                    tick_now >= next_drain + m_opts.txrelay_tick};
    m_next_relay_drain.store(NextRelayTick(tick_now, m_opts.txrelay_tick),
                             std::memory_order_relaxed);
    if (late && WITH_LOCK(m_relay_queue_mutex, return !m_relay_queue.empty())) {
        // A tick went by with transactions waiting (the message handler
        // was busy): they go out now, nothing is dropped.
        if (auto *m{node::GetNodeMetrics()}) {
            m->txrelay_tick_overrun.Inc();
        }
    }
    DrainRelayQueue();
}

void PeerManagerImpl::DrainRelayQueue() {
    std::vector<RelayQueueEntry> batch;
    WITH_LOCK(m_relay_queue_mutex, batch.swap(m_relay_queue));
    if (batch.empty()) {
        return;
    }
    if (m_opts.txrelay_shortids && !m_txrelay_index.Current()) {
        UpdateRelayEpoch();
    }

    // Relay peers (handshake complete, accepting transactions), and for
    // each whether it lacks each queued transaction: not in its known
    // filter, or stalled in avalanche for it. One lock per peer per tick.
    // A transaction stalled for any peer is being re-relayed so the quorum
    // can poll it again, so it goes to every peer that lacks it.
    std::vector<bool> stalled(batch.size());
    struct Target {
        NodeId id;
        Peer::TxRelay *relay;
        std::vector<bool> lacks;
        std::vector<uint32_t> picks;
    };
    std::vector<PeerRef> peers;
    std::vector<Target> targets;
    const auto *snowstorm{node::GetSnowstorm()};
    const bool skip_snowstorm_peers{snowstorm && snowstorm->ReconcilesExclusively()};
    {
        LOCK(m_peer_mutex);
        peers.reserve(m_peer_map.size());
        targets.reserve(m_peer_map.size());
        for (const auto &[id, peer] : m_peer_map) {
            auto *relay = peer->GetTxRelay();
            if (!relay) {
                continue;
            }
            // A peer without enough peers of its own opens no rounds, so
            // reconciliation wouldn't reach it, and it may be all a further peer has.
            if (skip_snowstorm_peers && peer->m_snowstorm_peer_exclusive) {
                continue;
            }
            LOCK(relay->m_tx_inventory_mutex);
            if (!relay->m_relay_ready ||
                !WITH_LOCK(relay->m_bloom_filter_mutex,
                           return relay->m_relay_txs)) {
                continue;
            }
            Target target{id, relay, std::vector<bool>(batch.size()), {}};
            for (size_t i = 0; i < batch.size(); ++i) {
                const TxId &txid = batch[i].txid;
                const bool is_stalled{
                    relay->m_avalanche_stalled_txids.count(txid) > 0};
                if (is_stalled) {
                    stalled[i] = true;
                }
                target.lacks[i] =
                    !relay->m_tx_inventory_known_filter.contains(txid) ||
                    is_stalled;
            }
            peers.push_back(peer);
            targets.push_back(std::move(target));
        }
    }
    if (targets.empty()) {
        return;
    }
    std::unordered_map<NodeId, size_t> target_index;
    target_index.reserve(targets.size());
    for (size_t t = 0; t < targets.size(); ++t) {
        target_index.emplace(targets[t].id, t);
    }

    const size_t fanout{TxRelayFanout(targets.size(), m_opts.txrelay_fanout_min,
                                      m_opts.txrelay_fanout_pct,
                                      m_opts.txrelay_fanout_max)};

    // The nearest in-mempool parent that was relayed recently, if any.
    std::vector<const std::vector<NodeId> *> parent_route(batch.size(),
                                                          nullptr);
    std::vector<std::optional<uint64_t>> admission_ranks(batch.size());
    using EntryFacts = txrelay::RelayInventoryQueue::EntryFacts;
    std::vector<EntryFacts> admission_facts(batch.size());
    // Read before the lookups: if a removal happens after them, this no longer
    // matches and the recorded facts aren't used.
    const uint64_t drain_removal_seq{m_mempool.GetRemovalSequence()};
    const auto facts_of = [&](const CTxMemPoolEntry &entry) {
        return EntryFacts{entry.GetFee(),
                          static_cast<uint32_t>(entry.GetTxSize()),
                          drain_removal_seq};
    };
    m_relay_inventory_work.enqueue_rank_lookups += batch.size();
    const bool need_parent_routes =
        targets.size() > fanout && !m_relay_routes.empty();
    if (!need_parent_routes) {
        RCULock lock;
        for (size_t i = 0; i < batch.size(); ++i) {
            m_mempool.withEntry(batch[i].txid, [&](const CTxMemPoolEntry &entry) {
                admission_ranks[i] = entry.GetEntryId();
                admission_facts[i] = facts_of(entry);
            });
        }
    } else {
        LOCK(m_mempool.cs);
        for (size_t i = 0; i < batch.size(); ++i) {
            const auto it{m_mempool.GetIter(batch[i].txid)};
            if (!it) {
                continue;
            }
            admission_ranks[i] = (**it)->GetEntryId();
            admission_facts[i] = facts_of(***it);
            if (!batch[i].local) {
                for (const auto &parent : (**it)->GetMemPoolParentsConst()) {
                    const auto route{
                        m_relay_routes.find(parent.get()->GetTx().GetId())};
                    if (route != m_relay_routes.end()) {
                        parent_route[i] = &route->second;
                        break;
                    }
                }
            }
        }
    }
    std::vector<size_t> candidates;
    std::vector<bool> chosen(targets.size());
    std::vector<std::pair<TxId, std::vector<NodeId>>> new_routes;
    new_routes.reserve(batch.size());
    for (size_t i = 0; i < batch.size(); ++i) {
        candidates.clear();
        for (size_t t = 0; t < targets.size(); ++t) {
            if (targets[t].lacks[i]) {
                candidates.push_back(t);
            }
        }
        std::fill(chosen.begin(), chosen.end(), false);
        if (batch[i].local || stalled[i] || candidates.size() <= fanout) {
            for (const size_t t : candidates) {
                chosen[t] = true;
            }
        } else {
            // Uniform sample of `fanout` candidates (partial Fisher-Yates)
            for (size_t j = 0; j < fanout; ++j) {
                const size_t pick{
                    j + size_t(m_rng.randrange(candidates.size() - j))};
                std::swap(candidates[j], candidates[pick]);
                chosen[candidates[j]] = true;
            }
            // Plus the peers its parent was announced to, so a child does
            // not reach a peer that never heard of the parent (an orphan).
            if (parent_route[i]) {
                for (const NodeId id : *parent_route[i]) {
                    const auto t{target_index.find(id)};
                    if (t != target_index.end() &&
                        targets[t->second].lacks[i]) {
                        chosen[t->second] = true;
                    }
                }
            }
        }
        std::vector<NodeId> route;
        for (size_t t = 0; t < targets.size(); ++t) {
            if (chosen[t]) {
                targets[t].picks.push_back(uint32_t(i));
                route.push_back(targets[t].id);
            }
        }
        new_routes.emplace_back(batch[i].txid, std::move(route));
    }

    size_t announcements{0};
    for (const auto &route : new_routes) {
        announcements += route.second.size();
    }
    if (auto *m{node::GetNodeMetrics()}) {
        m->txrelay_queue_depth.Set(double(batch.size()));
        const auto now{RelayTickNow()};
        for (size_t i = 0; i < batch.size(); ++i) {
            m->txrelay_fanout_peers.Record(new_routes[i].second.size());
            m->txrelay_first_seen_to_announce_seconds.RecordDuration(
                now - batch[i].queued);
        }
    }
    LogEvent(BCLog::TXRELAY, "txrelay_tick",
             "relay tick: {count} transactions, {peers} announcements queued")
        .Field(BCLog::LogField::Count, uint64_t(batch.size()))
        .Field(BCLog::LogField::Peers, uint64_t(announcements));

    for (auto &target : targets) {
        if (target.picks.empty()) {
            continue;
        }
        LOCK(target.relay->m_tx_inventory_mutex);
        for (const uint32_t i : target.picks) {
            target.relay->m_tx_inventory_to_send.SetRank(
                batch[i].txid, admission_ranks[i], admission_facts[i]);
        }
    }

    for (auto &[txid, route] : new_routes) {
        if (m_relay_routes.insert_or_assign(txid, std::move(route)).second) {
            m_relay_routes_order.push_back(txid);
        }
    }
    while (m_relay_routes_order.size() > MAX_RELAY_ROUTES) {
        m_relay_routes.erase(m_relay_routes_order.front());
        m_relay_routes_order.pop_front();
    }
    m_txrelay_wake.store(true, std::memory_order_relaxed);
}

void PeerManagerImpl::RefreshRelayInventoryAdmissions() {
    AssertLockHeld(g_msgproc_mutex);
    const uint64_t cursor = m_relay_admission_cursor;
    const uint64_t watermark = m_mempool.GetRelayAdmissionWatermark();
    if (watermark <= cursor) {
        return;
    }
    const uint64_t removal_seq = m_mempool.GetRemovalSequence();
    if (removal_seq == m_relay_last_removal_seq) {
        LOCK(m_peer_mutex);
        bool any_stale = false;
        size_t non_empty_peers = 0;
        for (const auto &[id, peer] : m_peer_map) {
            auto *relay = peer->GetTxRelay();
            if (!relay) continue;
            LOCK(relay->m_tx_inventory_mutex);
            if (relay->m_tx_inventory_to_send.Empty()) continue;
            ++non_empty_peers;
            if (relay->m_tx_inventory_to_send.StaleSize() > 0) {
                any_stale = true;
                break;
            }
        }
        if (!any_stale && m_mempool.GetRemovalSequence() == removal_seq) {
            const uint64_t delta = watermark - cursor;
            m_relay_inventory_work.new_admission_facts += delta;
            m_relay_inventory_work.peer_suffix_checks +=
                delta * non_empty_peers;
            m_relay_admission_cursor = watermark;
            return;
        }
    }
    uint64_t captured_removal_seq = 0;
    auto admissions = WITH_LOCK(m_mempool.cs, {
        captured_removal_seq = m_mempool.GetRemovalSequence();
        return m_mempool.ReadRelayAdmissionsAfter(cursor);
    });
    m_relay_inventory_work.new_admission_facts += admissions.entries.size();
    if (!admissions.entries.empty()) {
        // Release mempool.cs before taking peer/inventory locks: selection
        // keeps the existing inventory -> mempool lock order.
        LOCK(m_peer_mutex);
        for (const auto &[id, peer] : m_peer_map) {
            auto *relay = peer->GetTxRelay();
            if (!relay) continue;
            LOCK(relay->m_tx_inventory_mutex);
            if (relay->m_tx_inventory_to_send.Empty()) continue;
            m_relay_inventory_work.peer_suffix_checks += admissions.entries.size();
            for (const auto &entry : admissions.entries) {
                relay->m_tx_inventory_to_send.UpdateRankIfPresent(
                    entry.txid, entry.entry_id);
            }
        }
    }
    // Do not advance on partial application if a queue allocation fails.
    // This depends on serialized ID assignment AND publication; a future
    // parallel reservation counter is not a committed publication frontier.
    m_relay_admission_cursor = admissions.watermark;
    m_relay_last_removal_seq = captured_removal_seq;
}

void PeerManagerImpl::MarkPeerKnownTx(NodeId peer_id, const TxId &txid) {
    if (PeerRef peer = GetPeerRef(peer_id)) {
        AddKnownTx(*peer, txid);
    }
    if (TxRequestSize() > 0) {
        WITH_LOCK(cs_txrequest, m_txrequest.ForgetInvId(txid));
    }
}

void PeerManagerImpl::MarkPeerKnownTxBatch(
    NodeId peer_id, std::span<const CTransactionRef> txs) {
    if (txs.empty()) {
        return;
    }
    if (PeerRef peer = GetPeerRef(peer_id)) {
        if (auto tx_relay = peer->GetTxRelay()) {
            LOCK(tx_relay->m_tx_inventory_mutex);
            for (const auto &tx : txs) {
                if (!tx) {
                    continue;
                }
                const TxId &txid = tx->GetId();
                tx_relay->m_tx_inventory_known_filter.insert(txid);
                tx_relay->m_tx_inventory_to_send.Erase(txid);
            }
        }
    }
    if (TxRequestSize() > 0) {
        LOCK(cs_txrequest);
        if (m_txrequest.Size() > 0) {
            for (const auto &tx : txs) {
                if (!tx) {
                    continue;
                }
                const TxId &txid = tx->GetId();
                m_txrequest.ForgetInvId(txid);
                m_txrelay_index.ForEachEpoch(
                    [&](const txrelay::EpochKey &epoch)
                        EXCLUSIVE_LOCKS_REQUIRED(cs_txrequest) {
                        m_txrequest.ForgetInvId(TxId{txrelay::ShortIdRequestKey(
                            epoch.epoch_id,
                            m_txrelay_index.ShortId(epoch, txid))});
                    });
            }
        }
    }
}

void PeerManagerImpl::RelayProof(const avalanche::ProofId &proofid) {
    LOCK(m_peer_mutex);
    for (auto &it : m_peer_map) {
        Peer &peer = *it.second;

        if (!peer.m_proof_relay) {
            continue;
        }
        LOCK(peer.m_proof_relay->m_proof_inventory_mutex);
        if (!peer.m_proof_relay->m_proof_inventory_known_filter.contains(
                proofid)) {
            peer.m_proof_relay->m_proof_inventory_to_send.insert(proofid);
        }
    }
}

void PeerManagerImpl::RelayAddress(NodeId originator, const CAddress &addr,
                                   bool fReachable) {
    // We choose the same nodes within a given 24h window (if the list of
    // connected nodes does not change) and we don't relay to nodes that already
    // know an address. So within 24h we will likely relay a given address once.
    // This is to prevent a peer from unjustly giving their address better
    // propagation by sending it to us repeatedly.

    if (!fReachable && !addr.IsRelayable()) {
        return;
    }

    // Relay to a limited number of other nodes
    // Use deterministic randomness to send to the same nodes for 24 hours
    // at a time so the m_addr_knowns of the chosen nodes prevent repeats
    const uint64_t hash_addr{CServiceHash(0, 0)(addr)};
    const auto current_time{GetTime<std::chrono::seconds>()};
    // Adding address hash makes exact rotation time different per address,
    // while preserving periodicity.
    const uint64_t time_addr{
        (static_cast<uint64_t>(count_seconds(current_time)) + hash_addr) /
        count_seconds(ROTATE_ADDR_RELAY_DEST_INTERVAL)};

    const CSipHasher hasher{
        m_connman.GetDeterministicRandomizer(RANDOMIZER_ID_ADDRESS_RELAY)
            .Write(hash_addr)
            .Write(time_addr)};

    // Relay reachable addresses to 2 peers. Unreachable addresses are relayed
    // randomly to 1 or 2 peers.
    unsigned int nRelayNodes = (fReachable || (hasher.Finalize() & 1)) ? 2 : 1;
    std::array<std::pair<uint64_t, Peer *>, 2> best{
        {{0, nullptr}, {0, nullptr}}};
    assert(nRelayNodes <= best.size());

    LOCK(m_peer_mutex);

    for (auto &[id, peer] : m_peer_map) {
        if (peer->m_addr_relay_enabled && id != originator &&
            IsAddrCompatible(*peer, addr)) {
            uint64_t hashKey = CSipHasher(hasher).Write(id).Finalize();
            for (unsigned int i = 0; i < nRelayNodes; i++) {
                if (hashKey > best[i].first) {
                    std::copy(best.begin() + i, best.begin() + nRelayNodes - 1,
                              best.begin() + i + 1);
                    best[i] = std::make_pair(hashKey, peer.get());
                    break;
                }
            }
        }
    };

    for (unsigned int i = 0; i < nRelayNodes && best[i].first != 0; i++) {
        PushAddress(*best[i].second, addr);
    }
}

void PeerManagerImpl::PushBlockMessage(CNode &node,
                                       const BlockMessageCache::Message &msg) {
    CSerializedNetMsg out;
    out.m_type = NetMsgType::BLOCK;
    out.shared_data = msg.data;
    out.m_checksum = msg.checksum;
    m_connman.PushMessage(&node, std::move(out));
}

void PeerManagerImpl::PushBlockMessage(CNode &node, const BlockHash &hash,
                                       std::vector<uint8_t> &&payload) {
    if (!m_block_messages.Enabled() ||
        payload.size() < BLOCK_MESSAGE_CACHE_MIN_BYTES) {
        CSerializedNetMsg out;
        out.m_type = NetMsgType::BLOCK;
        out.data = std::move(payload);
        m_connman.PushMessage(&node, std::move(out));
        return;
    }
    if (auto *metrics{node::GetNodeMetrics()}) {
        metrics->p2p_block_message_cache_misses.Inc();
    }
    PushBlockMessage(node, m_block_messages.Put(hash, std::move(payload)));
}

void PeerManagerImpl::ProcessGetBlockData(const Config &config, CNode &pfrom,
                                          Peer &peer, const CInv &inv) {
    const BlockHash hash(inv.hash);

    std::shared_ptr<const CBlock> a_recent_block;
    std::shared_ptr<const CBlockHeaderAndShortTxIDs> a_recent_compact_block;
    {
        LOCK(m_most_recent_block_mutex);
        a_recent_block = m_most_recent_block;
        a_recent_compact_block = m_most_recent_compact_block;
    }

    bool need_activate_chain = false;
    {
        LOCK(cs_main);
        const CBlockIndex *pindex =
            m_chainman.m_blockman.LookupBlockIndex(hash);
        if (pindex) {
            if (pindex->HaveNumChainTxs() &&
                !pindex->IsValid(BlockValidity::SCRIPTS) &&
                pindex->IsValid(BlockValidity::TREE)) {
                // If we have the block and all of its parents, but have not yet
                // validated it, we might be in the middle of connecting it (ie
                // in the unlock of cs_main before ActivateBestChain but after
                // AcceptBlock). In this case, we need to run ActivateBestChain
                // prior to checking the relay conditions below.
                need_activate_chain = true;
            }
        }
    } // release cs_main before calling ActivateBestChain
    if (need_activate_chain) {
        BlockValidationState state;
        if (!m_chainman.ActiveChainstate().ActivateBestChain(
                state, a_recent_block, m_avalanche)) {
            LogDebug(BCLog::NET, "failed to activate chain (%s)\n",
                     state.ToString());
        }
    }

    const CBlockIndex *pindex{nullptr};
    const CBlockIndex *tip{nullptr};
    bool can_direct_fetch{false};
    FlatFilePos block_pos{};
    {
        LOCK(cs_main);
        pindex = m_chainman.m_blockman.LookupBlockIndex(hash);
        if (!pindex) {
            return;
        }
        if (!BlockRequestAllowed(pindex)) {
            LogDebug(BCLog::NET,
                     "%s: ignoring request from peer=%i for old "
                     "block that isn't in the main chain\n",
                     __func__, pfrom.GetId());
            return;
        }
        // Disconnect node in case we have reached the outbound limit for
        // serving historical blocks.
        if (m_connman.OutboundTargetReached(true) &&
            (((m_chainman.m_best_header != nullptr) &&
              (m_chainman.m_best_header->GetBlockTime() -
                   pindex->GetBlockTime() >
               HISTORICAL_BLOCK_AGE)) ||
             inv.IsMsgFilteredBlk()) &&
            // nodes with the download permission may exceed target
            !pfrom.HasPermission(NetPermissionFlags::Download)) {
            LogEvent(BCLog::NET, "peer_block_historical_limit",
                     "historical block serving limit reached, disconnect "
                     "peer={peer_id}")
                .Field(BCLog::LogField::PeerId, pfrom.GetId());
            pfrom.fDisconnect = true;
            return;
        }
        tip = m_chainman.ActiveChain().Tip();
        // Avoid leaking prune-height by never sending blocks below the
        // NODE_NETWORK_LIMITED threshold.
        // Add two blocks buffer extension for possible races
        if (!pfrom.HasPermission(NetPermissionFlags::NoBan) &&
            ((((peer.m_our_services & NODE_NETWORK_LIMITED) ==
               NODE_NETWORK_LIMITED) &&
              ((peer.m_our_services & NODE_NETWORK) != NODE_NETWORK) &&
              (tip->nHeight - pindex->nHeight >
               (int)NODE_NETWORK_LIMITED_MIN_BLOCKS + 2)))) {
            LogEvent(BCLog::NET, "peer_block_limited_height",
                     "Ignore block request below NODE_NETWORK_LIMITED "
                     "threshold, disconnect peer={peer_id}")
                .Field(BCLog::LogField::PeerId, pfrom.GetId());

            // disconnect node and prevent it from stalling (would otherwise
            // wait for the missing block)
            pfrom.fDisconnect = true;
            return;
        }
        // Pruned nodes may have deleted the block, so check whether it's
        // available before trying to send.
        if (!pindex->nStatus.hasData()) {
            return;
        }
        can_direct_fetch = CanDirectFetch();
        block_pos = pindex->GetBlockPos();
    }

    std::shared_ptr<const CBlock> pblock;
    auto handle_block_read_error = [&]() {
        if (WITH_LOCK(m_chainman.GetMutex(),
                      return m_chainman.m_blockman.IsBlockPruned(*pindex))) {
            LogDebug(BCLog::NET,
                     "Block was pruned before it could be read, disconnect "
                     "peer=%s\n",
                     pfrom.GetId());
        } else {
            LogErrorEvent(
                BCLog::ALL, "peer_block_disk_read_failed",
                "Cannot load block from disk, disconnect peer={peer_id}")
                .Field(BCLog::LogField::PeerId, pfrom.GetId());
        }
        pfrom.fDisconnect = true;
    };

    std::optional<BlockMessageCache::Message> cached_message;
    if (inv.IsMsgBlk() && m_block_messages.Enabled()) {
        cached_message = m_block_messages.Get(pindex->GetBlockHash());
    }
    if (cached_message) {
        // Served to another peer recently: no read, serialization or hash.
        if (auto *metrics{node::GetNodeMetrics()}) {
            metrics->p2p_block_message_cache_hits.Inc();
        }
        PushBlockMessage(pfrom, *cached_message);
    } else if (a_recent_block &&
               a_recent_block->GetHash() == pindex->GetBlockHash()) {
        pblock = a_recent_block;
    } else if (inv.IsMsgBlk()) {
        // Fast-path: in this case it is possible to serve the block directly
        // from disk, as the network format matches the format on disk.
        // Filtered and compact block requests need a deserialized block.
        std::vector<uint8_t> block_data;
        if (!m_chainman.m_blockman.ReadRawBlock(block_data, block_pos)) {
            handle_block_read_error();
            return;
        }
        PushBlockMessage(pfrom, pindex->GetBlockHash(), std::move(block_data));
        // Don't set pblock as we've sent the block
    } else {
        // Send block from disk
        std::shared_ptr<CBlock> pblockRead = std::make_shared<CBlock>();
        if (!m_chainman.m_blockman.ReadBlock(*pblockRead, block_pos)) {
            handle_block_read_error();
            return;
        }
        pblock = pblockRead;
    }
    if (pblock) {
        if (inv.IsMsgBlk()) {
            std::vector<uint8_t> payload;
            VectorWriter{payload, 0, *pblock};
            PushBlockMessage(pfrom, pindex->GetBlockHash(), std::move(payload));
        } else if (inv.IsMsgFilteredBlk()) {
            bool sendMerkleBlock = false;
            CMerkleBlock merkleBlock;
            if (auto tx_relay = peer.GetTxRelay()) {
                LOCK(tx_relay->m_bloom_filter_mutex);
                if (tx_relay->m_bloom_filter) {
                    sendMerkleBlock = true;
                    merkleBlock =
                        CMerkleBlock(*pblock, *tx_relay->m_bloom_filter);
                }
            }
            if (sendMerkleBlock) {
                MakeAndPushMessage(pfrom, NetMsgType::MERKLEBLOCK, merkleBlock);
                // CMerkleBlock just contains hashes, so also push any
                // transactions in the block the client did not see. This avoids
                // hurting performance by pointlessly requiring a round-trip.
                // Note that there is currently no way for a node to request any
                // single transactions we didn't send here - they must either
                // disconnect and retry or request the full block. Thus, the
                // protocol spec specified allows for us to provide duplicate
                // txn here, however we MUST always provide at least what the
                // remote peer needs.
                typedef std::pair<size_t, uint256> PairType;
                for (PairType &pair : merkleBlock.vMatchedTxn) {
                    MakeAndPushMessage(pfrom, NetMsgType::TX,
                                       *pblock->vtx[pair.first]);
                }
            }
            // else
            // no response
        } else if (inv.IsMsgSealedHeader()) {
            MakeAndPushMessage(pfrom, NetMsgType::SEALEDHEADER,
                               SealedHeader(*pblock));
        } else if (inv.IsMsgCmpctBlk()) {
            // If a peer is asking for old blocks, we're almost guaranteed they
            // won't have a useful mempool to match against a compact block, and
            // we don't feel like constructing the object for them, so instead
            // we respond with the full, non-compact block.
            if (can_direct_fetch &&
                pindex->nHeight >= tip->nHeight - MAX_CMPCTBLOCK_DEPTH) {
                if (a_recent_compact_block &&
                    a_recent_compact_block->header.GetHash() ==
                        pindex->GetBlockHash()) {
                    MakeAndPushMessage(pfrom, NetMsgType::CMPCTBLOCK,
                                       *a_recent_compact_block);
                } else {
                    CBlockHeaderAndShortTxIDs cmpctblock(
                        *pblock, FastRandomContext().rand64());
                    MakeAndPushMessage(pfrom, NetMsgType::CMPCTBLOCK,
                                       cmpctblock);
                }
            } else {
                MakeAndPushMessage(pfrom, NetMsgType::BLOCK, *pblock);
            }
        }
    }

    {
        LOCK(peer.m_block_inv_mutex);
        // Trigger the peer node to send a getblocks request for the next
        // batch of inventory.
        if (hash == peer.m_continuation_block) {
            // Send immediately. This must send even if redundant, and
            // we want it right after the last block so they don't wait for
            // other stuff first.
            std::vector<CInv> vInv;
            vInv.push_back(CInv(MSG_BLOCK, tip->GetBlockHash()));
            MakeAndPushMessage(pfrom, NetMsgType::INV, vInv);
            peer.m_continuation_block = BlockHash();
        }
    }
}

CTransactionRef PeerManagerImpl::FindTxForGetData(const Peer &peer,
                                                  const TxId &txid) {
    // If a tx was in the mempool prior to the last INV for this peer, permit
    // the request.
    const auto *tx_relay = Assume(peer.GetTxRelay());
    auto txinfo = m_mempool.info_for_relay(
        txid, WITH_LOCK(tx_relay->m_tx_inventory_mutex,
                        return tx_relay->m_last_inv_sequence));
    if (txinfo.tx) {
        return std::move(txinfo.tx);
    }

    // Or it might be from the most recent block
    {
        LOCK(m_most_recent_block_mutex);
        if (m_most_recent_block_txs == nullptr &&
            m_most_recent_block != nullptr) {
            auto most_recent_block_txs =
                std::make_unique<std::map<TxId, CTransactionRef>>();
            for (const auto &tx : m_most_recent_block->vtx) {
                most_recent_block_txs->emplace(tx->GetId(), tx);
            }
            m_most_recent_block_txs = std::move(most_recent_block_txs);
        }
        if (m_most_recent_block_txs != nullptr) {
            auto it = m_most_recent_block_txs->find(txid);
            if (it != m_most_recent_block_txs->end()) {
                return it->second;
            }
        }
    }

    return {};
}

//! Determine whether or not a peer can request a proof, and return it (or
//! nullptr if not found or not allowed).
avalanche::ProofRef
PeerManagerImpl::FindProofForGetData(const Peer &peer,
                                     const avalanche::ProofId &proofid,
                                     const std::chrono::seconds now) {
    avalanche::ProofRef proof;

    bool send_unconditionally =
        m_avalanche->withPeerManager([&](const avalanche::PeerManager &pm) {
            return pm.forPeer(proofid, [&](const avalanche::Peer &peer) {
                proof = peer.proof;

                // If we know that proof for long enough, allow for requesting
                // it.
                return peer.registration_time <=
                       now - UNCONDITIONAL_RELAY_DELAY;
            });
        });

    if (!proof) {
        // Always send our local proof if it gets requested, assuming it's
        // valid. This will make it easier to bind with peers upon startup where
        // the status of our proof is unknown pending for a block. Note that it
        // still needs to have been announced first (presumably via an avahello
        // message).
        proof = m_avalanche->getLocalProof();
    }

    // We don't have this proof
    if (!proof) {
        return avalanche::ProofRef();
    }

    if (send_unconditionally) {
        return proof;
    }

    // Otherwise, the proofs must have been announced recently.
    if (peer.m_proof_relay->m_recently_announced_proofs &&
        peer.m_proof_relay->m_recently_announced_proofs->contains(proofid)) {
        return proof;
    }

    return avalanche::ProofRef();
}

void PeerManagerImpl::ProcessGetData(
    const Config &config, CNode &pfrom, Peer &peer,
    const std::atomic<bool> &interruptMsgProc) {
    AssertLockNotHeld(cs_main);

    auto tx_relay = peer.GetTxRelay();

    std::deque<CInv>::iterator it = peer.m_getdata_requests.begin();
    std::vector<CInv> vNotFound;

    const auto now{GetTime<std::chrono::seconds>()};

    // Process as many TX or AVA_PROOF items from the front of the getdata
    // queue as possible, since they're common and it's efficient to batch
    // process them.
    while (it != peer.m_getdata_requests.end() &&
           (it->IsMsgProof() || it->IsMsgTx())) {
        if (interruptMsgProc) {
            return;
        }
        // The send buffer provides backpressure. If there's no space in
        // the buffer, pause processing until the next call.
        if (pfrom.fPauseSend) {
            break;
        }

        const CInv &inv = *it++;

        if (inv.IsMsgProof()) {
            if (!m_avalanche) {
                vNotFound.push_back(inv);
                continue;
            }
            const avalanche::ProofId proofid(inv.hash);
            auto proof = FindProofForGetData(peer, proofid, now);
            if (proof) {
                MakeAndPushMessage(pfrom, NetMsgType::AVAPROOF, *proof);
                m_avalanche->withPeerManager([&](avalanche::PeerManager &pm) {
                    pm.removeUnbroadcastProof(proofid);
                });
            } else {
                vNotFound.push_back(inv);
            }

            continue;
        }

        if (inv.IsMsgTx()) {
            if (tx_relay == nullptr) {
                // Ignore GETDATA requests for transactions from
                // block-relay-only peers and peers that asked us not to
                // announce transactions.
                continue;
            }

            const TxId txid(inv.hash);
            CTransactionRef tx = FindTxForGetData(peer, txid);
            if (tx) {
                MakeAndPushMessage(pfrom, NetMsgType::TX, *tx);
                m_mempool.RemoveUnbroadcastTx(txid);
            } else {
                vNotFound.push_back(inv);
            }

            continue;
        }

        // It's neither a proof nor a transaction
        break;
    }

    // Only process one BLOCK item per call, since they're uncommon and can be
    // expensive to process.
    if (it != peer.m_getdata_requests.end() && !pfrom.fPauseSend) {
        const CInv &inv = *it++;
        if (inv.IsGenBlkMsg()) {
            ProcessGetBlockData(config, pfrom, peer, inv);
        }
        // else: If the first item on the queue is an unknown type, we erase it
        // and continue processing the queue on the next call.
    }

    peer.m_getdata_requests.erase(peer.m_getdata_requests.begin(), it);

    if (!vNotFound.empty()) {
        // Let the peer know that we didn't find what it asked for, so it
        // doesn't have to wait around forever. SPV clients care about this
        // message: it's needed when they are recursively walking the
        // dependencies of relevant unconfirmed transactions. SPV clients want
        // to do that because they want to know about (and store and rebroadcast
        // and risk analyze) the dependencies of transactions relevant to them,
        // without having to download the entire memory pool. Also, other nodes
        // can use these messages to automatically request a transaction from
        // some other peer that annnounced it, and stop waiting for us to
        // respond. In normal operation, we often send NOTFOUND messages for
        // parents of transactions that we relay; if a peer is missing a parent,
        // they may assume we have them and request the parents from us.
        MakeAndPushMessage(pfrom, NetMsgType::NOTFOUND, vNotFound);
    }
}

void PeerManagerImpl::SendBlockTransactions(
    CNode &pfrom, Peer &peer, const CBlock &block,
    const BlockTransactionsRequest &req) {
    BlockTransactions resp(req);
    for (size_t i = 0; i < req.indices.size(); i++) {
        if (req.indices[i] >= block.vtx.size()) {
            Misbehaving(peer, "getblocktxn with out-of-bounds tx indices");
            return;
        }
        resp.txn[i] = block.vtx[req.indices[i]];
    }
    LOCK(cs_main);
    MakeAndPushMessage(pfrom, NetMsgType::BLOCKTXN, resp);
}

bool PeerManagerImpl::CheckHeadersPoW(const std::vector<CBlockHeader> &headers,
                                      const Consensus::Params &consensusParams,
                                      Peer &peer) {
    // Do these headers have proof-of-work matching what's claimed?
    if (!HasValidProofOfWork(headers, consensusParams)) {
        Misbehaving(peer, "header with invalid proof of work");
        return false;
    }

    // Are these headers connected to each other?
    if (!CheckHeadersAreContinuous(headers)) {
        Misbehaving(peer, "non-continuous headers sequence");
        return false;
    }
    return true;
}

arith_uint256 PeerManagerImpl::GetAntiDoSWorkThreshold() {
    arith_uint256 near_chaintip_work = 0;
    LOCK(cs_main);
    if (m_chainman.ActiveChain().Tip() != nullptr) {
        const CBlockIndex *tip = m_chainman.ActiveChain().Tip();
        // Use a 144 block buffer, so that we'll accept headers that fork from
        // near our tip.
        near_chaintip_work =
            tip->nChainWork -
            std::min<arith_uint256>(144 * GetBlockProof(*tip), tip->nChainWork);
    }
    return std::max(near_chaintip_work, m_chainman.MinimumChainWork());
}

/**
 * Special handling for unconnecting headers that might be part of a block
 * announcement.
 *
 * We'll send a getheaders message in response to try to connect the chain.
 */
void PeerManagerImpl::HandleUnconnectingHeaders(
    CNode &pfrom, Peer &peer, const std::vector<CBlockHeader> &headers) {
    // Try to fill in the missing headers.
    const CBlockIndex *best_header{
        WITH_LOCK(cs_main, return m_chainman.m_best_header)};
    if (MaybeSendGetHeaders(pfrom, GetLocator(best_header), peer)) {
        LogDebug(
            BCLog::NET,
            "received header %s: missing prev block %s, sending getheaders "
            "(%d) to end (peer=%d)\n",
            headers[0].GetHash().ToString(),
            headers[0].hashPrevBlock.ToString(), best_header->nHeight,
            pfrom.GetId());
    }

    // Set hashLastUnknownBlock for this peer, so that if we
    // eventually get the headers - even from a different peer -
    // we can use this peer to download.
    WITH_LOCK(cs_main,
              UpdateBlockAvailability(pfrom.GetId(), headers.back().GetHash()));
}

bool PeerManagerImpl::CheckHeadersAreContinuous(
    const std::vector<CBlockHeader> &headers) const {
    BlockHash hashLastBlock;
    for (const CBlockHeader &header : headers) {
        if (!hashLastBlock.IsNull() && header.hashPrevBlock != hashLastBlock) {
            return false;
        }
        hashLastBlock = header.GetHash();
    }
    return true;
}

bool PeerManagerImpl::IsContinuationOfLowWorkHeadersSync(
    Peer &peer, CNode &pfrom, std::vector<CBlockHeader> &headers) {
    if (peer.m_headers_sync) {
        auto result = peer.m_headers_sync->ProcessNextHeaders(
            headers, headers.size() == MAX_HEADERS_RESULTS);
        // If it is a valid continuation, we should treat the existing
        // getheaders request as responded to.
        if (result.success) {
            peer.m_last_getheaders_timestamp = {};
        }
        if (result.request_more) {
            auto locator = peer.m_headers_sync->NextHeadersRequestLocator();
            // If we were instructed to ask for a locator, it should not be
            // empty.
            Assume(!locator.vHave.empty());
            // We can only be instructed to request more if processing was
            // successful.
            Assume(result.success);
            if (!locator.vHave.empty()) {
                // It should be impossible for the getheaders request to fail,
                // because we just cleared the last getheaders timestamp.
                bool sent_getheaders =
                    MaybeSendGetHeaders(pfrom, locator, peer);
                Assume(sent_getheaders);
                LogEvent(
                    BCLog::NET, "peer_headers_requested",
                    "more getheaders (from {block_hash}) to peer={peer_id}")
                    .Field(BCLog::LogField::BlockHash, locator.vHave.front())
                    .Field(BCLog::LogField::PeerId, pfrom.GetId());
            }
        }

        if (peer.m_headers_sync->GetState() == HeadersSyncState::State::FINAL) {
            peer.m_headers_sync.reset(nullptr);

            // Delete this peer's entry in m_headers_presync_stats.
            // If this is m_headers_presync_bestpeer, it will be replaced later
            // by the next peer that triggers the else{} branch below.
            LOCK(m_headers_presync_mutex);
            m_headers_presync_stats.erase(pfrom.GetId());
        } else {
            // Build statistics for this peer's sync.
            HeadersPresyncStats stats;
            stats.first = peer.m_headers_sync->GetPresyncWork();
            if (peer.m_headers_sync->GetState() ==
                HeadersSyncState::State::PRESYNC) {
                stats.second = {peer.m_headers_sync->GetPresyncHeight(),
                                peer.m_headers_sync->GetPresyncTime()};
            }

            // Update statistics in stats.
            LOCK(m_headers_presync_mutex);
            m_headers_presync_stats[pfrom.GetId()] = stats;
            auto best_it =
                m_headers_presync_stats.find(m_headers_presync_bestpeer);
            bool best_updated = false;
            if (best_it == m_headers_presync_stats.end()) {
                // If the cached best peer is outdated, iterate over all
                // remaining ones (including newly updated one) to find the best
                // one.
                NodeId peer_best{-1};
                const HeadersPresyncStats *stat_best{nullptr};
                for (const auto &[_peer, _stat] : m_headers_presync_stats) {
                    if (!stat_best || _stat > *stat_best) {
                        peer_best = _peer;
                        stat_best = &_stat;
                    }
                }
                m_headers_presync_bestpeer = peer_best;
                best_updated = (peer_best == pfrom.GetId());
            } else if (best_it->first == pfrom.GetId() ||
                       stats > best_it->second) {
                // pfrom was and remains the best peer, or pfrom just became
                // best.
                m_headers_presync_bestpeer = pfrom.GetId();
                best_updated = true;
            }
            if (best_updated && stats.second.has_value()) {
                // If the best peer updated, and it is in its first phase,
                // signal.
                m_headers_presync_should_signal = true;
            }
        }

        if (result.success) {
            // We only overwrite the headers passed in if processing was
            // successful.
            headers.swap(result.pow_validated_headers);
        }

        return result.success;
    }
    // Either we didn't have a sync in progress, or something went wrong
    // processing these headers, or we are returning headers to the caller to
    // process.
    return false;
}

bool PeerManagerImpl::TryLowWorkHeadersSync(
    Peer &peer, CNode &pfrom, const CBlockIndex *chain_start_header,
    std::vector<CBlockHeader> &headers) {
    // Calculate the claimed total work on this chain.
    arith_uint256 total_work =
        chain_start_header->nChainWork + CalculateClaimedHeadersWork(headers);

    // Our dynamic anti-DoS threshold (minimum work required on a headers chain
    // before we'll store it)
    arith_uint256 minimum_chain_work = GetAntiDoSWorkThreshold();

    // Avoid DoS via low-difficulty-headers by only processing if the headers
    // are part of a chain with sufficient work.
    if (total_work < minimum_chain_work) {
        // Only try to sync with this peer if their headers message was full;
        // otherwise they don't have more headers after this so no point in
        // trying to sync their too-little-work chain.
        if (headers.size() == MAX_HEADERS_RESULTS) {
            // Note: we could advance to the last header in this set that is
            // known to us, rather than starting at the first header (which we
            // may already have); however this is unlikely to matter much since
            // ProcessHeadersMessage() already handles the case where all
            // headers in a received message are already known and are
            // ancestors of m_best_header or chainActive.Tip(), by skipping
            // this logic in that case. So even if the first header in this set
            // of headers is known, some header in this set must be new, so
            // advancing to the first unknown header would be a small effect.
            LOCK(peer.m_headers_sync_mutex);
            peer.m_headers_sync.reset(
                new HeadersSyncState(peer.m_id, m_chainparams.GetConsensus(),
                                     chain_start_header, minimum_chain_work));

            // Now a HeadersSyncState object for tracking this synchronization
            // is created, process the headers using it as normal. Failures are
            // handled inside of IsContinuationOfLowWorkHeadersSync.
            (void)IsContinuationOfLowWorkHeadersSync(peer, pfrom, headers);
        } else {
            LogDebug(BCLog::NET,
                     "Ignoring low-work chain (height=%u) from peer=%d\n",
                     chain_start_header->nHeight + headers.size(),
                     pfrom.GetId());
        }
        // The peer has not yet given us a chain that meets our work threshold,
        // so we want to prevent further processing of the headers in any case.
        headers = {};
        return true;
    }

    return false;
}

bool PeerManagerImpl::IsAncestorOfBestHeaderOrTip(const CBlockIndex *header) {
    return header != nullptr &&
           ((m_chainman.m_best_header != nullptr &&
             header ==
                 m_chainman.m_best_header->GetAncestor(header->nHeight)) ||
            m_chainman.ActiveChain().Contains(header));
}

bool PeerManagerImpl::MaybeSendGetHeaders(CNode &pfrom,
                                          const CBlockLocator &locator,
                                          Peer &peer) {
    const auto current_time = NodeClock::now();

    // Only allow a new getheaders message to go out if we don't have a recent
    // one already in-flight
    if (current_time - peer.m_last_getheaders_timestamp >
        HEADERS_RESPONSE_TIME) {
        MakeAndPushMessage(pfrom, NetMsgType::GETHEADERS, locator, uint256());
        peer.m_last_getheaders_timestamp = current_time;
        return true;
    }
    return false;
}

/**
 * Given a new headers tip ending in last_header, potentially request blocks
 * towards that tip. We require that the given tip have at least as much work as
 * our tip, and for our current tip to be "close to synced" (see
 * CanDirectFetch()).
 */
void PeerManagerImpl::HeadersDirectFetchBlocks(const Config &config,
                                               CNode &pfrom,
                                               const CBlockIndex &last_header) {
    LOCK(cs_main);
    CNodeState *nodestate = State(pfrom.GetId());

    if (CanDirectFetch() && last_header.IsValid(BlockValidity::TREE) &&
        m_chainman.ActiveChain().Tip()->nChainWork <= last_header.nChainWork) {
        std::vector<const CBlockIndex *> vToFetch;
        const CBlockIndex *pindexWalk{&last_header};
        // Calculate all the blocks we'd need to switch to last_header, up to
        // a limit.
        while (pindexWalk && !m_chainman.ActiveChain().Contains(pindexWalk) &&
               vToFetch.size() <= MAX_BLOCKS_IN_TRANSIT_PER_PEER) {
            if (!pindexWalk->nStatus.hasData() &&
                !IsBlockRequested(pindexWalk->GetBlockHash())) {
                // We don't have this block, and it's not yet in flight.
                vToFetch.push_back(pindexWalk);
            }
            pindexWalk = pindexWalk->pprev;
        }
        // If pindexWalk still isn't on our main chain, we're looking at a
        // very large reorg at a time we think we're close to caught up to
        // the main chain -- this shouldn't really happen. Bail out on the
        // direct fetch and rely on parallel download instead.
        if (!m_chainman.ActiveChain().Contains(pindexWalk)) {
            LogDebug(BCLog::NET, "Large reorg, won't direct fetch to %s (%d)\n",
                     last_header.GetBlockHash().ToString(),
                     last_header.nHeight);
        } else {
            std::vector<CInv> vGetData;
            // Download as much as possible, from earliest to latest.
            for (const CBlockIndex *pindex : reverse_iterate(vToFetch)) {
                if (nodestate->vBlocksInFlight.size() >=
                    MAX_BLOCKS_IN_TRANSIT_PER_PEER) {
                    // Can't download any more from this peer
                    break;
                }
                vGetData.push_back(CInv(MSG_BLOCK, pindex->GetBlockHash()));
                BlockRequested(config, pfrom.GetId(), *pindex);
                LogEvent(BCLog::NET, "peer_block_requested",
                         "Requesting block {block_hash} from  peer={peer_id}")
                    .Field(BCLog::LogField::BlockHash, pindex->GetBlockHash())
                    .Field(BCLog::LogField::PeerId, pfrom.GetId());
            }
            if (vGetData.size() > 1) {
                LogEvent(
                    BCLog::NET, "relay_headers_direct_fetch",
                    "Downloading blocks toward {block_hash} ({height}) via "
                    "headers direct fetch")
                    .Field(BCLog::LogField::BlockHash,
                           last_header.GetBlockHash())
                    .Field(BCLog::LogField::Height, last_header.nHeight);
            }
            if (vGetData.size() > 0) {
                if (!m_opts.ignore_incoming_txs &&
                    nodestate->m_provides_cmpctblocks && vGetData.size() == 1 &&
                    mapBlocksInFlight.size() == 1 &&
                    last_header.pprev->IsValid(BlockValidity::CHAIN)) {
                    // In any case, we want to download using a compact
                    // block, not a regular one.
                    vGetData[0] = CInv(MSG_CMPCT_BLOCK, vGetData[0].hash);
                }
                MakeAndPushMessage(pfrom, NetMsgType::GETDATA, vGetData);
            }
        }
    }
}

/**
 * Given receipt of headers from a peer ending in last_header, along with
 * whether that header was new and whether the headers message was full,
 * update the state we keep for the peer.
 */
void PeerManagerImpl::UpdatePeerStateForReceivedHeaders(
    CNode &pfrom, Peer &peer, const CBlockIndex &last_header,
    bool received_new_header, bool may_have_more_headers) {
    LOCK(cs_main);

    CNodeState *nodestate = State(pfrom.GetId());

    UpdateBlockAvailability(pfrom.GetId(), last_header.GetBlockHash());

    // From here, pindexBestKnownBlock should be guaranteed to be non-null,
    // because it is set in UpdateBlockAvailability. Some nullptr checks are
    // still present, however, as belt-and-suspenders.

    if (received_new_header &&
        last_header.nChainWork > m_chainman.ActiveChain().Tip()->nChainWork) {
        nodestate->m_last_block_announcement = GetTime();
    }

    // If we're in IBD, we want outbound peers that will serve us a useful
    // chain. Disconnect peers that are on chains with insufficient work.
    if (m_chainman.IsInitialBlockDownload() && !may_have_more_headers) {
        // When nCount < MAX_HEADERS_RESULTS, we know we have no more
        // headers to fetch from this peer.
        if (nodestate->pindexBestKnownBlock &&
            nodestate->pindexBestKnownBlock->nChainWork <
                m_chainman.MinimumChainWork()) {
            // This peer has too little work on their headers chain to help
            // us sync -- disconnect if it is an outbound disconnection
            // candidate.
            // Note: We compare their tip to the minimum chain work (rather than
            // m_chainman.ActiveChain().Tip()) because we won't start block
            // download until we have a headers chain that has at least
            // the minimum chain work, even if a peer has a chain past our tip,
            // as an anti-DoS measure.
            if (pfrom.IsOutboundOrBlockRelayConn()) {
                LogInfoEvent(
                    BCLog::ALL, "peer_headers_insufficient_work",
                    "Disconnecting outbound peer {peer_id} -- headers chain has insufficient work")
                    .Field(BCLog::LogField::PeerId, pfrom.GetId());
                pfrom.fDisconnect = true;
            }
        }
    }

    // If this is an outbound full-relay peer, check to see if we should
    // protect it from the bad/lagging chain logic.
    // Note that outbound block-relay peers are excluded from this
    // protection, and thus always subject to eviction under the bad/lagging
    // chain logic.
    // See ChainSyncTimeoutState.
    if (!pfrom.fDisconnect && pfrom.IsFullOutboundConn() &&
        nodestate->pindexBestKnownBlock != nullptr) {
        if (m_outbound_peers_with_protect_from_disconnect <
                MAX_OUTBOUND_PEERS_TO_PROTECT_FROM_DISCONNECT &&
            nodestate->pindexBestKnownBlock->nChainWork >=
                m_chainman.ActiveChain().Tip()->nChainWork &&
            !nodestate->m_chain_sync.m_protect) {
            LogEvent(BCLog::NET, "peer_eviction_protected",
                     "Protecting outbound peer={peer_id} from eviction")
                .Field(BCLog::LogField::PeerId, pfrom.GetId());
            nodestate->m_chain_sync.m_protect = true;
            ++m_outbound_peers_with_protect_from_disconnect;
        }
    }
}

void PeerManagerImpl::ProcessHeadersMessage(const Config &config, CNode &pfrom,
                                            Peer &peer,
                                            std::vector<CBlockHeader> &&headers,
                                            bool via_compact_block) {
    size_t nCount = headers.size();

    if (nCount == 0) {
        // Nothing interesting. Stop asking this peers for more headers.
        // If we were in the middle of headers sync, receiving an empty headers
        // message suggests that the peer suddenly has nothing to give us
        // (perhaps it reorged to our chain). Clear download state for this
        // peer.
        LOCK(peer.m_headers_sync_mutex);
        if (peer.m_headers_sync) {
            peer.m_headers_sync.reset(nullptr);
            LOCK(m_headers_presync_mutex);
            m_headers_presync_stats.erase(pfrom.GetId());
        }
        // A headers message with no headers cannot be an announcement, so
        // assume it is a response to our last getheaders request, if there is
        // one.
        peer.m_last_getheaders_timestamp = {};
        return;
    }

    // Before we do any processing, make sure these pass basic sanity checks.
    // We'll rely on headers having valid proof-of-work further down, as an
    // anti-DoS criteria (note: this check is required before passing any
    // headers into HeadersSyncState).
    if (!CheckHeadersPoW(headers, m_chainparams.GetConsensus(), peer)) {
        // Misbehaving() calls are handled within CheckHeadersPoW(), so we can
        // just return. (Note that even if a header is announced via compact
        // block, the header itself should be valid, so this type of error can
        // always be punished.)
        return;
    }

    const CBlockIndex *pindexLast = nullptr;

    // We'll set already_validated_work to true if these headers are
    // successfully processed as part of a low-work headers sync in progress
    // (either in PRESYNC or REDOWNLOAD phase).
    // If true, this will mean that any headers returned to us (ie during
    // REDOWNLOAD) can be validated without further anti-DoS checks.
    bool already_validated_work = false;

    // If we're in the middle of headers sync, let it do its magic.
    bool have_headers_sync = false;
    {
        LOCK(peer.m_headers_sync_mutex);

        already_validated_work =
            IsContinuationOfLowWorkHeadersSync(peer, pfrom, headers);

        // The headers we passed in may have been:
        // - untouched, perhaps if no headers-sync was in progress, or some
        //   failure occurred
        // - erased, such as if the headers were successfully processed and no
        //   additional headers processing needs to take place (such as if we
        //   are still in PRESYNC)
        // - replaced with headers that are now ready for validation, such as
        //   during the REDOWNLOAD phase of a low-work headers sync.
        // So just check whether we still have headers that we need to process,
        // or not.
        if (headers.empty()) {
            return;
        }

        have_headers_sync = !!peer.m_headers_sync;
    }

    // Do these headers connect to something in our block index?
    const CBlockIndex *chain_start_header{
        WITH_LOCK(::cs_main, return m_chainman.m_blockman.LookupBlockIndex(
                                 headers[0].hashPrevBlock))};
    bool headers_connect_blockindex{chain_start_header != nullptr};

    if (!headers_connect_blockindex) {
        // This could be a BIP 130 block announcement, use
        // special logic for handling headers that don't connect, as this
        // could be benign.
        HandleUnconnectingHeaders(pfrom, peer, headers);
        return;
    }

    // If headers connect, assume that this is in response to any outstanding
    // getheaders request we may have sent, and clear out the time of our last
    // request. Non-connecting headers cannot be a response to a getheaders
    // request.
    peer.m_last_getheaders_timestamp = {};

    // If the headers we received are already in memory and an ancestor of
    // m_best_header or our tip, skip anti-DoS checks. These headers will not
    // use any more memory (and we are not leaking information that could be
    // used to fingerprint us).
    const CBlockIndex *last_received_header{nullptr};
    {
        LOCK(cs_main);
        last_received_header =
            m_chainman.m_blockman.LookupBlockIndex(headers.back().GetHash());
        if (IsAncestorOfBestHeaderOrTip(last_received_header)) {
            already_validated_work = true;
        }
    }

    // If our peer has NetPermissionFlags::NoBan privileges, then bypass our
    // anti-DoS logic (this saves bandwidth when we connect to a trusted peer
    // on startup).
    if (pfrom.HasPermission(NetPermissionFlags::NoBan)) {
        already_validated_work = true;
    }

    // At this point, the headers connect to something in our block index.
    // Do anti-DoS checks to determine if we should process or store for later
    // processing.
    if (!already_validated_work &&
        TryLowWorkHeadersSync(peer, pfrom, chain_start_header, headers)) {
        // If we successfully started a low-work headers sync, then there
        // should be no headers to process any further.
        Assume(headers.empty());
        return;
    }

    // At this point, we have a set of headers with sufficient work on them
    // which can be processed.

    // If we don't have the last header, then this peer will have given us
    // something new (if these headers are valid).
    bool received_new_header{last_received_header == nullptr};

    // Now process all the headers.
    BlockValidationState state;
    if (!m_chainman.ProcessNewBlockHeaders(headers, /*min_pow_checked=*/true,
                                           state, &pindexLast)) {
        if (state.IsInvalid()) {
            MaybePunishNodeForBlock(pfrom.GetId(), state, via_compact_block,
                                    "invalid header received");
            return;
        }
    }

    if (!pindexLast) {
        LogError("headers message processed but no pindexLast\n");
        // Nothing to do here
        return;
    }

    // Consider fetching more headers if we are not using our headers-sync
    // mechanism.
    if (nCount == MAX_HEADERS_RESULTS && !have_headers_sync) {
        // Headers message had its maximum size; the peer may have more headers.
        if (MaybeSendGetHeaders(pfrom, GetLocator(pindexLast), peer)) {
            LogDebug(
                BCLog::NET,
                "more getheaders (%d) to end to peer=%d (startheight:%d)\n",
                pindexLast->nHeight, pfrom.GetId(), peer.m_starting_height);
        }
    }

    UpdatePeerStateForReceivedHeaders(pfrom, peer, *pindexLast,
                                      received_new_header,
                                      nCount == MAX_HEADERS_RESULTS);

    // Consider immediately downloading blocks.
    HeadersDirectFetchBlocks(config, pfrom, *pindexLast);
}

void PeerManagerImpl::ProcessInvalidTx(NodeId nodeid,
                                       const CTransactionRef &ptx,
                                       const TxValidationState &state,
                                       bool maybe_add_extra_compact_tx) {
    AssertLockNotHeld(m_peer_mutex);
    AssertLockHeld(g_msgproc_mutex);
    AssertLockHeld(cs_main);

    const TxId &txid = ptx->GetId();

    LogDebug(BCLog::MEMPOOLREJ, "%s from peer=%d was not accepted: %s\n",
             txid.ToString(), nodeid, state.ToString());

    if (state.GetResult() == TxValidationResult::TX_MISSING_INPUTS) {
        return;
    }

    if (m_avalanche &&
        m_avalanche->isPreconsensusActivated(m_chainman.ActiveTip()) &&
        state.GetResult() == TxValidationResult::TX_AVALANCHE_RECONSIDERABLE) {
        return;
    }

    // A native TxId doesn't commit to witnesses, so this failure may be down to
    // this copy's witness alone. Refusing the TxId, or dropping its announcements,
    // would let anyone holding a transaction block its honest copies until the next
    // tip for the price of one bad body.
    const bool native{ptx->nVersion == 7};
    {
        LOCK(m_recent_rejects_mutex);
        if (state.GetResult() == TxValidationResult::TX_PACKAGE_RECONSIDERABLE) {
            // If the result is TX_PACKAGE_RECONSIDERABLE, add it to
            // m_recent_rejects_package_reconsiderable because we should not
            // download or submit this transaction by itself again, but may
            // submit it as part of a package later.
            m_recent_rejects_package_reconsiderable.insert(txid);
            m_has_recent_rejects_reconsiderable.store(
                true, std::memory_order_relaxed);
        } else if (!native) {
            m_recent_rejects.insert(txid);
            m_has_recent_rejects.store(true, std::memory_order_relaxed);
        }
    }
    if (!native && TxRequestSize() > 0) {
        WITH_LOCK(cs_txrequest, m_txrequest.ForgetInvId(txid));
    }

    // Retained wire bytes duplicate the fields, so they would halve the size this
    // gate was chosen to admit.
    if (maybe_add_extra_compact_tx &&
        RecursiveDynamicUsage(*ptx) - ptx->RetainedWireBytes() < 100000) {
        AddToCompactExtraTransactions(ptx);
    }

    MaybePunishNodeForTx(nodeid, state);

    // If the tx failed in ProcessOrphanTx, it should be removed from the
    // orphanage unless the tx was still missing inputs. If the tx was not in
    // the orphanage, EraseTx does nothing and returns 0.
    if (m_mempool.withOrphanage([&txid](TxOrphanage &orphanage) {
            return orphanage.EraseTx(txid);
        }) > 0) {
        LogEvent(BCLog::TXPACKAGES, "relay_orphan_removed",
            "   removed orphan tx {txid}")
        .Field(BCLog::LogField::TxId, txid);
    }
}

void PeerManagerImpl::ReconsiderOrphansSpending(const CTransaction &tx) {
    if (m_mempool.HasOrphans()) {
        m_mempool.withOrphanage([&tx](TxOrphanage &orphanage) {
            orphanage.AddChildrenToWorkSet(tx);
            // If it came from the orphanage, remove it. No-op if the tx is not in
            // txorphanage.
            orphanage.EraseTx(tx.GetId());
        });
    }
}

void PeerManagerImpl::ProcessValidTx(
    NodeId nodeid, const CTransactionRef &tx,
    std::vector<CTransactionRef> *relay_batch) {
    AssertLockNotHeld(m_peer_mutex);
    AssertLockHeld(g_msgproc_mutex);

    // As this version of the transaction was acceptable, we can forget about
    // any requests for it. No-op if the tx is not in txrequest.
    if (TxRequestSize() > 0) {
        WITH_LOCK(cs_txrequest, m_txrequest.ForgetInvId(tx->GetId()));
        ForgetShortIdRequests(tx->GetId());
    }

    ReconsiderOrphansSpending(*tx);

    LogDebug(
        BCLog::MEMPOOL,
        "AcceptToMemoryPool: peer=%d: accepted %s (poolsz %u txn, %u kB)\n",
        nodeid, tx->GetId().ToString(), m_mempool.size(),
        m_mempool.DynamicMemoryUsage() / 1000);

    if (relay_batch) {
        relay_batch->push_back(tx);
    } else {
        RelayTransaction(tx->GetId());
    }
}

void PeerManagerImpl::ProcessSingleTx(
    CNode &pfrom, Peer &peer, const CTransactionRef &ptx,
    const PrecomputedAdmissionChecks *precomputed, bool measure_lock,
    std::vector<CTransactionRef> *relay_batch) {
    AssertLockHeld(g_msgproc_mutex);
    if (!ptx) {
        return;
    }
    AddKnownTx(peer, ptx->GetId());

    const auto waiting = SteadyClock::now();
    LOCK(cs_main);
    node::AdmissionLockTimer timer(waiting, measure_lock);

    if (!PrepareTxAdmission(pfrom, ptx)) {
        return;
    }
    const MempoolAcceptResult result = m_chainman.ProcessTransaction(
        ptx, /*test_accept=*/false, {}, precomputed);
    FinishTxAdmission(pfrom, peer, ptx, result, relay_batch);
}

bool PeerManagerImpl::PrepareTxAdmission(CNode &pfrom,
                                         const CTransactionRef &ptx) {
    AssertLockHeld(g_msgproc_mutex);
    const CTransaction &tx = *ptx;
    const TxId &txid = tx.GetId();

    if (TxRequestSize() > 0) {
        LOCK(cs_txrequest);
        m_txrequest.ReceivedResponse(pfrom.GetId(), txid);
        // Whichever way it came, it answers this peer's announcements of its
        // short id. Other peers' stay registered until the transaction is
        // accepted: this copy may never get a verdict, or may fail where
        // another would not.
        m_txrelay_index.ForEachEpoch([&](const txrelay::EpochKey &epoch)
                                         EXCLUSIVE_LOCKS_REQUIRED(cs_txrequest) {
            m_txrequest.ReceivedResponse(
                pfrom.GetId(),
                TxId{txrelay::ShortIdRequestKey(
                    epoch.epoch_id, m_txrelay_index.ShortId(epoch, txid))});
        });
    }
    if (TxRequestSize() > 0 && m_mempool.exists(txid)) {
        ForgetShortIdRequests(txid);
    }
    const bool already_have =
        AlreadyHaveTx(txid, /*include_reconsiderable=*/true);
    if (auto *m{node::GetNodeMetrics()}) {
        m->txrelay_body_recv.Inc();
        if (already_have) {
            m->txrelay_body_dup.Inc();
        }
    }

    if (already_have) {
        if (pfrom.HasPermission(NetPermissionFlags::ForceRelay)) {
            if (!m_mempool.exists(tx.GetId())) {
                LogInfoEvent(BCLog::ALL, "relay_forced_nonmempool_rejected",
                             "Not relaying non-mempool transaction {txid} from"
                             " forcerelay peer={peer_id}")
                    .Field(BCLog::LogField::TxId, tx.GetId())
                    .Field(BCLog::LogField::PeerId, pfrom.GetId());
            } else {
                LogInfoEvent(BCLog::ALL, "relay_transaction_forced",
                             "Force relaying tx {txid} from peer={peer_id}")
                    .Field(BCLog::LogField::TxId, tx.GetId())
                    .Field(BCLog::LogField::PeerId, pfrom.GetId());
                // Forced relay goes to every peer, like a local transaction.
                RelayTransactionBatch({&ptx, 1}, /*is_local=*/true);
            }
        }

        if (m_has_recent_rejects_reconsiderable.load(
                std::memory_order_relaxed) &&
            WITH_LOCK(m_recent_rejects_mutex,
                      return m_recent_rejects_package_reconsiderable.contains(
                          txid))) {
            LOCK(cs_main);
            LogEvent(BCLog::TXPACKAGES, "relay_orphan_reconsiderable_parent",
                     "found tx {txid} in reconsiderable rejects, looking "
                     "for child in orphanage")
                .Field(BCLog::LogField::TxId, txid);
            if (auto package_to_validate{Find1P1CPackage(ptx, pfrom.GetId())}) {
                const auto package_result{
                    ProcessNewPackage(m_chainman.ActiveChainstate(), m_mempool,
                                      package_to_validate->m_txns,
                                      /*test_accept=*/false)};
                LogDebug(BCLog::TXPACKAGES,
                         "package evaluation for %s: %s (%s)\n",
                         package_to_validate->ToString(),
                         package_result.m_state.IsValid() ? "package accepted"
                                                          : "package rejected",
                         package_result.m_state.ToString());
                ProcessPackageResult(package_to_validate.value(),
                                     package_result);
            }
        }
        return false;
    }
    return true;
}

bool PeerManagerImpl::InputsAvailable(const CTransaction &tx) {
    AssertLockHeld(cs_main);
    LOCK(m_mempool.cs);
    const CCoinsViewMemPool view{&m_chainman.ActiveChainstate().CoinsTip(),
                                 m_mempool};
    return std::all_of(tx.vin.begin(), tx.vin.end(), [&](const CTxIn &txin) {
        return view.GetCoin(txin.prevout).has_value();
    });
}

void PeerManagerImpl::FinishTxAdmission(
    CNode &pfrom, Peer &peer, const CTransactionRef &ptx,
    const MempoolAcceptResult &result,
    std::vector<CTransactionRef> *relay_batch, bool reconsidered) {
    AssertLockHeld(g_msgproc_mutex);
    AssertLockHeld(cs_main);
    const CTransaction &tx = *ptx;
    const TxId &txid = tx.GetId();
    const TxValidationState &state = result.m_state;

    if (result.m_result_type == MempoolAcceptResult::ResultType::VALID) {
        ProcessValidTx(pfrom.GetId(), ptx, relay_batch);
        pfrom.m_last_tx_time = GetTime<std::chrono::seconds>();
    } else if (state.GetResult() == TxValidationResult::TX_MISSING_INPUTS &&
               !reconsidered && InputsAvailable(tx)) {
        // With parallel admission, the missing inputs can arrive (from the
        // mempool or a block) between this verdict and now: admit it again
        // instead of keeping it as an orphan.
        if (!AlreadyHaveTx(txid, /*include_reconsiderable=*/true)) {
            const MempoolAcceptResult again{m_chainman.ProcessTransaction(ptx)};
            FinishTxAdmission(pfrom, peer, ptx, again, relay_batch,
                              /*reconsidered=*/true);
        }
    } else if (state.GetResult() == TxValidationResult::TX_MISSING_INPUTS) {
        bool fRejectedParents = false;

        std::vector<TxId> unique_parents;
        unique_parents.reserve(tx.vin.size());
        for (const CTxIn &txin : tx.vin) {
            unique_parents.push_back(txin.prevout.GetTxId());
        }
        std::sort(unique_parents.begin(), unique_parents.end());
        unique_parents.erase(
            std::unique(unique_parents.begin(), unique_parents.end()),
            unique_parents.end());

        std::optional<TxId> rejected_parent_reconsiderable;
        if (m_has_recent_rejects.load(std::memory_order_relaxed) ||
            m_has_recent_rejects_reconsiderable.load(
                std::memory_order_relaxed)) {
            LOCK(m_recent_rejects_mutex);
            for (const TxId &parent_txid : unique_parents) {
                if (m_recent_rejects.contains(parent_txid)) {
                    fRejectedParents = true;
                    break;
                }

                if (m_recent_rejects_package_reconsiderable.contains(
                        parent_txid) &&
                    !m_mempool.exists(parent_txid)) {
                    if (rejected_parent_reconsiderable.has_value()) {
                        fRejectedParents = true;
                        break;
                    }
                    rejected_parent_reconsiderable = parent_txid;
                }
            }
        }
        if (!fRejectedParents) {
            const auto current_time{GetTime<std::chrono::microseconds>()};

            for (const TxId &parent_txid : unique_parents) {
                AddKnownTx(peer, parent_txid);
                if (!AlreadyHaveTx(parent_txid,
                                   /*include_reconsiderable=*/false)) {
                    AddTxAnnouncement(pfrom, parent_txid, current_time);
                }
            }

            if (unsigned int nEvicted =
                    m_mempool.withOrphanage(
                        [&](TxOrphanage &orphanage) NO_THREAD_SAFETY_ANALYSIS {
                            if (orphanage.AddTx(ptx, pfrom.GetId())) {
                                AddToCompactExtraTransactions(ptx);
                            }
                            return orphanage.LimitTxs(m_opts.max_orphan_txs,
                                                      m_rng);
                        }) > 0) {
                LogEvent(BCLog::TXPACKAGES, "relay_orphan_overflow",
                         "orphanage overflow, removed {count} tx")
                    .Field(BCLog::LogField::Count, nEvicted);
            }

            // Window covered here: a parent that becomes available after the
            // InputsAvailable check above and before this orphan is stored,
            // and whose scan for orphan children ran in between. Both steps
            // run on the message thread holding cs_main and g_msgproc_mutex;
            // mempool admission (Phase C of staged admission, ATMP) and block
            // connection take cs_main, and the scans (ProcessValidTx,
            // BlockConnected) run after the parent's admission, so no such
            // interleaving is known and no test can construct one. Kept as a
            // guard should a future path admit a parent without cs_main.
            for (const TxId &parent_txid : unique_parents) {
                if (const CTransactionRef parent{m_mempool.get(parent_txid)}) {
                    m_mempool.withOrphanage([&parent](TxOrphanage &orphanage) {
                        orphanage.AddChildrenToWorkSet(*parent);
                    });
                }
            }

            if (TxRequestSize() > 0) {
                WITH_LOCK(cs_txrequest, m_txrequest.ForgetInvId(tx.GetId()));
            }
        } else {
            LogEvent(BCLog::MEMPOOL, "relay_orphan_rejected_parents",
                     "not keeping orphan with rejected parents {txid}")
                .Field(BCLog::LogField::TxId, tx.GetId());
            {
                LOCK(m_recent_rejects_mutex);
                m_recent_rejects.insert(tx.GetId());
                m_has_recent_rejects.store(true, std::memory_order_relaxed);
            }
            if (TxRequestSize() > 0) {
                WITH_LOCK(cs_txrequest, m_txrequest.ForgetInvId(tx.GetId()));
            }
        }
    }
    if (state.IsInvalid()) {
        ProcessInvalidTx(pfrom.GetId(), ptx, state,
                         /*maybe_add_extra_compact_tx=*/true);
    }
    if (state.GetResult() == TxValidationResult::TX_PACKAGE_RECONSIDERABLE) {
        LogEvent(BCLog::TXPACKAGES, "relay_orphan_reconsiderable_failure",
                 "tx {txid} failed but reconsiderable, looking for child "
                 "in orphanage")
            .Field(BCLog::LogField::TxId, txid);
        if (auto package_to_validate{Find1P1CPackage(ptx, pfrom.GetId())}) {
            const auto package_result{
                ProcessNewPackage(m_chainman.ActiveChainstate(), m_mempool,
                                  package_to_validate->m_txns,
                                  /*test_accept=*/false)};
            LogDebug(BCLog::TXPACKAGES,
                     "package evaluation for %s: %s (%s)\n",
                     package_to_validate->ToString(),
                     package_result.m_state.IsValid() ? "package accepted"
                                                      : "package rejected",
                     package_result.m_state.ToString());
            ProcessPackageResult(package_to_validate.value(), package_result);
        }
    }

    if (state.GetResult() == TxValidationResult::TX_AVALANCHE_RECONSIDERABLE) {
        if (TxRequestSize() > 0) {
            WITH_LOCK(cs_txrequest, m_txrequest.ForgetInvId(tx.GetId()));
        }

        unsigned int nEvicted{0};
        m_mempool.withConflicting(
            [&](TxConflicting &conflicting) NO_THREAD_SAFETY_ANALYSIS {
                conflicting.AddTx(ptx, pfrom.GetId());
                nEvicted =
                    conflicting.LimitTxs(m_opts.max_conflicting_txs, m_rng);
            });

        if (nEvicted > 0) {
            LogEvent(BCLog::TXPACKAGES, "relay_conflicting_pool_overflow",
                     "conflicting pool overflow, removed {count} tx")
                .Field(BCLog::LogField::Count, nEvicted);
        }
    }
}

std::vector<PrecomputedAdmissionChecks>
PrecomputeTxRelayBatch(const std::vector<CTransactionRef> &txs)
    LOCKS_EXCLUDED(cs_main) {
    AssertLockNotHeld(cs_main);
    std::vector<PrecomputedAdmissionChecks> checks(txs.size());
    // Persistent, bounded workers; concurrent/nested submissions run inline.
    // Each range owns distinct receive-order slots. Scripts remain admission's
    // work and never run on these preprocessing workers.
    util::GetParallelRangeExecutor().Run(txs.size(), /*grain=*/8,
        [&](size_t begin, size_t end) {
            for (size_t i = begin; i < end; ++i) {
                if (!txs[i]) continue;
                PrecomputedBatchTxData regular;
                PrecomputeSingleTxData(*txs[i], regular);
                checks[i].txid = txs[i]->GetId();
                checks[i].regular_tx_checked = regular.regular_tx_checked;
                checks[i].regular_tx_valid = regular.regular_tx_valid;
                checks[i].regular_tx_state = std::move(regular.regular_tx_state);
            }
        }, /*max_participants=*/8);
    return checks;
}

void PeerManagerImpl::ProcessTxBatch(
    CNode &pfrom, Peer &peer, const std::vector<CTransactionRef> &ptxs) {
    AssertLockHeld(g_msgproc_mutex);
    if (ptxs.empty()) {
        return;
    }

    if (ptxs.size() == 1) {
        ProcessSingleTx(pfrom, peer, ptxs[0]);
        return;
    }

    if (ptxs.size() >= 16) {
        std::vector<COutPoint> prefetch_outpoints;
        prefetch_outpoints.reserve(ptxs.size() * 2);
        for (const auto &ptx : ptxs) {
            if (!ptx) continue;
            for (const auto &in : ptx->vin) {
                if (in.nFlags != 3) prefetch_outpoints.push_back(in.prevout);
            }
        }
        m_chainman.PrefetchActiveOutpointsLockFree(prefetch_outpoints);
    }
    // Restore the context-free work lost from the original P2P batch patch.
    // The staged admission thread already does its own unlocked precompute;
    // this path is used only when serial peer admission coalesces a burst.
    // Keep slots in receive order, including duplicates and invalid entries.
    const auto precomputed = ptxs.size() >= 8
                                 ? PrecomputeTxRelayBatch(ptxs)
                                 : std::vector<PrecomputedAdmissionChecks>{};

    // An untrusted burst is not an atomic RPC package. Never validate the
    // entire burst and then repeat it after one member fails: a bad final
    // member otherwise doubles expensive admission work. One pass retains
    // valid members and gives each transaction the ordinary orphan/reject
    // handling, while sharing cs_main and deferring snapshot publication.
    std::vector<CTransactionRef> relay_batch;
    relay_batch.reserve(ptxs.size());
    {
        const auto waiting = SteadyClock::now();
        LOCK(cs_main);
        node::AdmissionLockTimer timer(waiting);
        struct PublicationScope {
            CTxMemPool &pool;
            std::optional<CTxMemPool::ScopedSnapshotDefer> defer;
            explicit PublicationScope(CTxMemPool &p) : pool(p) {
                LOCK(pool.cs);
                defer.emplace(pool);
            }
            ~PublicationScope() {
                LOCK(pool.cs);
                defer.reset();
            }
        } publication_scope(m_mempool);
        for (size_t i = 0; i < ptxs.size(); ++i) {
            if (pfrom.fDisconnect) break;
            ProcessSingleTx(pfrom, peer, ptxs[i],
                            precomputed.empty() ? nullptr : &precomputed[i],
                            /*measure_lock=*/false, &relay_batch);
        }
    }
    if (!relay_batch.empty()) {
        RelayTransactionBatch(relay_batch, /*is_local=*/false);
    }
}

void PeerManagerImpl::ProcessPackageResult(
    const PackageToValidate &package_to_validate,
    const PackageMempoolAcceptResult &package_result) {
    AssertLockNotHeld(m_peer_mutex);
    AssertLockHeld(g_msgproc_mutex);
    AssertLockHeld(cs_main);

    const auto &package = package_to_validate.m_txns;
    const auto &senders = package_to_validate.m_senders;

    if (package_result.m_state.IsInvalid()) {
        LOCK(m_recent_rejects_mutex);
        m_recent_rejects_package_reconsiderable.insert(GetPackageHash(package));
        m_has_recent_rejects_reconsiderable.store(
            true, std::memory_order_relaxed);
    }
    // We currently only expect to process 1-parent-1-child packages. Remove if
    // this changes.
    if (!Assume(package.size() == 2)) {
        return;
    }

    // Iterate backwards to erase in-package descendants from the orphanage
    // before they become relevant in AddChildrenToWorkSet.
    auto package_iter = package.rbegin();
    auto senders_iter = senders.rbegin();
    while (package_iter != package.rend()) {
        const auto &tx = *package_iter;
        const NodeId nodeid = *senders_iter;
        const auto it_result{package_result.m_tx_results.find(tx->GetId())};

        // It is not guaranteed that a result exists for every transaction.
        if (it_result != package_result.m_tx_results.end()) {
            const auto &tx_result = it_result->second;
            switch (tx_result.m_result_type) {
                case MempoolAcceptResult::ResultType::VALID: {
                    ProcessValidTx(nodeid, tx);
                    break;
                }
                case MempoolAcceptResult::ResultType::INVALID: {
                    // Don't add to vExtraTxnForCompact, as these transactions
                    // should have already been added there when added to the
                    // orphanage or rejected for TX_PACKAGE_RECONSIDERABLE.
                    // This should be updated if package submission is ever used
                    // for transactions that haven't already been validated
                    // before.
                    ProcessInvalidTx(nodeid, tx, tx_result.m_state,
                                     /*maybe_add_extra_compact_tx=*/false);
                    break;
                }
                case MempoolAcceptResult::ResultType::MEMPOOL_ENTRY: {
                    // AlreadyHaveTx() should be catching transactions that are
                    // already in mempool.
                    Assume(false);
                    break;
                }
            }
        }
        package_iter++;
        senders_iter++;
    }
}

std::optional<PeerManagerImpl::PackageToValidate>
PeerManagerImpl::Find1P1CPackage(const CTransactionRef &ptx, NodeId nodeid) {
    AssertLockNotHeld(m_peer_mutex);
    AssertLockHeld(g_msgproc_mutex);
    AssertLockHeld(cs_main);

    const auto &parent_txid{ptx->GetId()};

    {
        LOCK(m_recent_rejects_mutex);
        Assume(m_recent_rejects_package_reconsiderable.contains(parent_txid));
    }

    // Prefer children from this peer. This helps prevent censorship attempts in
    // which an attacker sends lots of fake children for the parent, and we
    // (unluckily) keep selecting the fake children instead of the real one
    // provided by the honest peer.
    const auto cpfp_candidates_same_peer{
        m_mempool.withOrphanage([&ptx, nodeid](const TxOrphanage &orphanage) {
            return orphanage.GetChildrenFromSamePeer(ptx, nodeid);
        })};

    // These children should be sorted from newest to oldest.
    for (const auto &child : cpfp_candidates_same_peer) {
        Package maybe_cpfp_package{ptx, child};
        if (!WITH_LOCK(m_recent_rejects_mutex,
                       return m_recent_rejects_package_reconsiderable.contains(
                           GetPackageHash(maybe_cpfp_package)))) {
            return PeerManagerImpl::PackageToValidate{ptx, child, nodeid,
                                                      nodeid};
        }
    }

    // If no suitable candidate from the same peer is found, also try children
    // that were provided by a different peer. This is useful because sometimes
    // multiple peers announce both transactions to us, and we happen to
    // download them from different peers (we wouldn't have known that these 2
    // transactions are related). We still want to find 1p1c packages then.
    //
    // If we start tracking all announcers of orphans, we can restrict this
    // logic to parent + child pairs in which both were provided by the same
    // peer, i.e. delete this step.
    const auto cpfp_candidates_different_peer{
        m_mempool.withOrphanage([&ptx, nodeid](const TxOrphanage &orphanage) {
            return orphanage.GetChildrenFromDifferentPeer(ptx, nodeid);
        })};

    // Find the first 1p1c that hasn't already been rejected. We randomize the
    // order to not create a bias that attackers can use to delay package
    // acceptance.
    //
    // Create a random permutation of the indices.
    std::vector<size_t> tx_indices(cpfp_candidates_different_peer.size());
    std::iota(tx_indices.begin(), tx_indices.end(), 0);
    Shuffle(tx_indices.begin(), tx_indices.end(), m_rng);

    for (const auto index : tx_indices) {
        // If we already tried a package and failed for any reason, the combined
        // hash was cached in m_recent_rejects_package_reconsiderable.
        const auto [child_tx, child_sender] =
            cpfp_candidates_different_peer.at(index);
        Package maybe_cpfp_package{ptx, child_tx};
        if (!WITH_LOCK(m_recent_rejects_mutex,
                       return m_recent_rejects_package_reconsiderable.contains(
                           GetPackageHash(maybe_cpfp_package)))) {
            return PeerManagerImpl::PackageToValidate{ptx, child_tx, nodeid,
                                                      child_sender};
        }
    }
    return std::nullopt;
}

bool PeerManagerImpl::ProcessOrphanTx(const Config &config, Peer &peer) {
    AssertLockHeld(g_msgproc_mutex);
    if (!m_mempool.HasOrphans()) {
        return false;
    }
    LOCK(cs_main);

    while (CTransactionRef porphanTx =
               m_mempool.withOrphanage([&peer](TxOrphanage &orphanage) {
                   return orphanage.GetTxToReconsider(peer.m_id);
               })) {
        const MempoolAcceptResult result =
            m_chainman.ProcessTransaction(porphanTx);
        const TxValidationState &state = result.m_state;
        const TxId &orphanTxId = porphanTx->GetId();

        if (result.m_result_type == MempoolAcceptResult::ResultType::VALID) {
            LogEvent(BCLog::TXPACKAGES, "relay_orphan_accepted",
                "   accepted orphan tx {txid}")
            .Field(BCLog::LogField::TxId, orphanTxId);
            ProcessValidTx(peer.m_id, porphanTx);
            return true;
        }

        if (state.GetResult() != TxValidationResult::TX_MISSING_INPUTS) {
            LogDebug(BCLog::TXPACKAGES,
                     "   invalid orphan tx %s from peer=%d. %s\n",
                     orphanTxId.ToString(), peer.m_id, state.ToString());

            if (Assume(state.IsInvalid() &&
                       state.GetResult() != TxValidationResult::TX_NO_MEMPOOL &&
                       state.GetResult() !=
                           TxValidationResult::TX_RESULT_UNSET)) {
                ProcessInvalidTx(peer.m_id, porphanTx, state,
                                 /*maybe_add_extra_compact_tx=*/false);
            }

            return true;
        }
    }

    return false;
}

bool PeerManagerImpl::PrepareBlockFilterRequest(
    CNode &node, Peer &peer, BlockFilterType filter_type, uint32_t start_height,
    const BlockHash &stop_hash, uint32_t max_height_diff,
    const CBlockIndex *&stop_index, BlockFilterIndex *&filter_index) {
    const bool supported_filter_type =
        (filter_type == BlockFilterType::BASIC &&
         (peer.m_our_services & NODE_COMPACT_FILTERS));
    if (!supported_filter_type) {
        LogDebug(BCLog::NET,
                 "peer %d requested unsupported block filter type: %d\n",
                 node.GetId(), static_cast<uint8_t>(filter_type));
        node.fDisconnect = true;
        return false;
    }

    {
        LOCK(cs_main);
        stop_index = m_chainman.m_blockman.LookupBlockIndex(stop_hash);

        // Check that the stop block exists and the peer would be allowed to
        // fetch it.
        if (!stop_index || !BlockRequestAllowed(stop_index)) {
            LogDebug(BCLog::NET, "peer %d requested invalid block hash: %s\n",
                     node.GetId(), stop_hash.ToString());
            node.fDisconnect = true;
            return false;
        }
    }

    uint32_t stop_height = stop_index->nHeight;
    if (start_height > stop_height) {
        LogDebug(
            BCLog::NET,
            "peer %d sent invalid getcfilters/getcfheaders with " /* Continued
                                                                   */
            "start height %d and stop height %d\n",
            node.GetId(), start_height, stop_height);
        node.fDisconnect = true;
        return false;
    }
    if (stop_height - start_height >= max_height_diff) {
        LogDebug(BCLog::NET,
                 "peer %d requested too many cfilters/cfheaders: %d / %d\n",
                 node.GetId(), stop_height - start_height + 1, max_height_diff);
        node.fDisconnect = true;
        return false;
    }

    filter_index = GetBlockFilterIndex(filter_type);
    if (!filter_index) {
        LogDebug(BCLog::NET, "Filter index for supported type %s not found\n",
                 BlockFilterTypeName(filter_type));
        return false;
    }

    return true;
}

void PeerManagerImpl::ProcessGetCFilters(CNode &node, Peer &peer,
                                         DataStream &vRecv) {
    uint8_t filter_type_ser;
    uint32_t start_height;
    BlockHash stop_hash;

    vRecv >> filter_type_ser >> start_height >> stop_hash;

    const BlockFilterType filter_type =
        static_cast<BlockFilterType>(filter_type_ser);

    const CBlockIndex *stop_index;
    BlockFilterIndex *filter_index;
    if (!PrepareBlockFilterRequest(node, peer, filter_type, start_height,
                                   stop_hash, MAX_GETCFILTERS_SIZE, stop_index,
                                   filter_index)) {
        return;
    }

    std::vector<BlockFilter> filters;
    if (!filter_index->LookupFilterRange(start_height, stop_index, filters)) {
        LogDebug(BCLog::NET,
                 "Failed to find block filter in index: filter_type=%s, "
                 "start_height=%d, stop_hash=%s\n",
                 BlockFilterTypeName(filter_type), start_height,
                 stop_hash.ToString());
        return;
    }

    for (const auto &filter : filters) {
        MakeAndPushMessage(node, NetMsgType::CFILTER, filter);
    }
}

void PeerManagerImpl::ProcessGetCFHeaders(CNode &node, Peer &peer,
                                          DataStream &vRecv) {
    uint8_t filter_type_ser;
    uint32_t start_height;
    BlockHash stop_hash;

    vRecv >> filter_type_ser >> start_height >> stop_hash;

    const BlockFilterType filter_type =
        static_cast<BlockFilterType>(filter_type_ser);

    const CBlockIndex *stop_index;
    BlockFilterIndex *filter_index;
    if (!PrepareBlockFilterRequest(node, peer, filter_type, start_height,
                                   stop_hash, MAX_GETCFHEADERS_SIZE, stop_index,
                                   filter_index)) {
        return;
    }

    uint256 prev_header;
    if (start_height > 0) {
        const CBlockIndex *const prev_block =
            stop_index->GetAncestor(static_cast<int>(start_height - 1));
        if (!filter_index->LookupFilterHeader(prev_block, prev_header)) {
            LogDebug(BCLog::NET,
                     "Failed to find block filter header in index: "
                     "filter_type=%s, block_hash=%s\n",
                     BlockFilterTypeName(filter_type),
                     prev_block->GetBlockHash().ToString());
            return;
        }
    }

    std::vector<uint256> filter_hashes;
    if (!filter_index->LookupFilterHashRange(start_height, stop_index,
                                             filter_hashes)) {
        LogDebug(BCLog::NET,
                 "Failed to find block filter hashes in index: filter_type=%s, "
                 "start_height=%d, stop_hash=%s\n",
                 BlockFilterTypeName(filter_type), start_height,
                 stop_hash.ToString());
        return;
    }

    MakeAndPushMessage(node, NetMsgType::CFHEADERS, filter_type_ser,
                       stop_index->GetBlockHash(), prev_header, filter_hashes);
}

void PeerManagerImpl::ProcessGetCFCheckPt(CNode &node, Peer &peer,
                                          DataStream &vRecv) {
    uint8_t filter_type_ser;
    BlockHash stop_hash;

    vRecv >> filter_type_ser >> stop_hash;

    const BlockFilterType filter_type =
        static_cast<BlockFilterType>(filter_type_ser);

    const CBlockIndex *stop_index;
    BlockFilterIndex *filter_index;
    if (!PrepareBlockFilterRequest(
            node, peer, filter_type, /*start_height=*/0, stop_hash,
            /*max_height_diff=*/std::numeric_limits<uint32_t>::max(),
            stop_index, filter_index)) {
        return;
    }

    std::vector<uint256> headers(stop_index->nHeight / CFCHECKPT_INTERVAL);

    // Populate headers.
    const CBlockIndex *block_index = stop_index;
    for (int i = headers.size() - 1; i >= 0; i--) {
        int height = (i + 1) * CFCHECKPT_INTERVAL;
        block_index = block_index->GetAncestor(height);

        if (!filter_index->LookupFilterHeader(block_index, headers[i])) {
            LogDebug(BCLog::NET,
                     "Failed to find block filter header in index: "
                     "filter_type=%s, block_hash=%s\n",
                     BlockFilterTypeName(filter_type),
                     block_index->GetBlockHash().ToString());
            return;
        }
    }

    MakeAndPushMessage(node, NetMsgType::CFCHECKPT, filter_type_ser,
                       stop_index->GetBlockHash(), headers);
}

bool IsAvalancheMessageType(const std::string &msg_type) {
    return msg_type == NetMsgType::AVAHELLO ||
           msg_type == NetMsgType::AVAPOLL ||
           msg_type == NetMsgType::AVARESPONSE ||
           msg_type == NetMsgType::AVAPROOF ||
           msg_type == NetMsgType::GETAVAADDR ||
           msg_type == NetMsgType::GETAVAPROOFS ||
           msg_type == NetMsgType::AVAPROOFS ||
           msg_type == NetMsgType::AVAPROOFSREQ;
}

uint32_t
PeerManagerImpl::GetAvalancheVoteForBlock(const BlockHash &hash) const {
    AssertLockHeld(cs_main);

    const CBlockIndex *pindex = m_chainman.m_blockman.LookupBlockIndex(hash);

    // Unknown block.
    if (!pindex) {
        return -1;
    }

    // Invalid block
    if (pindex->nStatus.isInvalid()) {
        return 1;
    }

    // Parked block
    if (pindex->nStatus.isOnParkedChain()) {
        return 2;
    }

    const CBlockIndex *pindexTip = m_chainman.ActiveChain().Tip();
    const CBlockIndex *pindexFork = LastCommonAncestor(pindex, pindexTip);

    // Active block.
    if (pindex == pindexFork) {
        return 0;
    }

    // Fork block.
    if (pindexFork != pindexTip) {
        return 3;
    }

    // Missing block data.
    if (!pindex->nStatus.hasData()) {
        return -2;
    }

    // This block is built on top of the tip, we have the data, it
    // is pending connection or rejection.
    return -3;
};

uint32_t
PeerManagerImpl::GetAvalancheVoteForTx(const avalanche::Processor &avalanche,
                                       const TxId &id) const {
    // Recently confirmed
    if (WITH_LOCK(m_recent_confirmed_transactions_mutex,
                  return m_recent_confirmed_transactions.contains(id))) {
        return 0;
    }

    CTransactionRef mempool_tx;
    {
        LOCK(::cs_main);

        if (m_has_recent_rejects.load(std::memory_order_relaxed) &&
            WITH_LOCK(m_recent_rejects_mutex,
                      return m_recent_rejects.contains(id))) {
            return 1;
        }

        LOCK(m_mempool.cs);

        // Finalized
        if (m_mempool.isAvalancheFinalizedPreConsensus(id)) {
            return 0;
        }

        // Accepted in mempool
        if (auto iter = m_mempool.GetIter(id)) {
            mempool_tx = (**iter)->GetSharedTx();
        } else {
            // Conflicting tx
            if (m_mempool.withConflicting(
                    [&id](const TxConflicting &conflicting) {
                        return conflicting.HaveTx(id);
                    })) {
                return 2;
            }

            // Orphan tx
            if (m_mempool.withOrphanage([&id](const TxOrphanage &orphanage) {
                    return orphanage.HaveTx(id);
                })) {
                return -2;
            }
        }
    } // release cs_main and mempool.cs locks

    // isPolled() access the vote records, and should be accessed with cs_main
    // released.
    // If the tx is in the mempool...
    if (mempool_tx) {
        // ... and in the polled list
        if (avalanche.isPolled(mempool_tx)) {
            return 0;
        }

        // ... but not in the polled list
        return -3;
    }

    // Unknown tx
    return -1;
};

/**
 * Decide a response for an Avalanche poll about the given proof.
 *
 * @param[in] id   The id of the proof being polled for
 * @return         Our current vote for the proof
 */
static uint32_t getAvalancheVoteForProof(const avalanche::Processor &avalanche,
                                         const avalanche::ProofId &id) {
    return avalanche.withPeerManager([&id](avalanche::PeerManager &pm) {
        // Rejected proof
        if (pm.isInvalid(id)) {
            return 1;
        }

        // The proof is actively bound to a peer
        if (pm.isBoundToPeer(id)) {
            return 0;
        }

        // Unknown proof
        if (!pm.exists(id)) {
            return -1;
        }

        // Immature proof
        if (pm.isImmature(id)) {
            return 2;
        }

        // Not immature, but in conflict with an actively bound proof
        if (pm.isInConflictingPool(id)) {
            return 3;
        }

        // The proof is known, not rejected, not immature, not a conflict, but
        // for some reason unbound. This should not happen if the above pools
        // are managed correctly, but added for robustness.
        return -2;
    });
};

void PeerManagerImpl::ProcessBlock(const Config &config, CNode &node,
                                   const std::shared_ptr<const CBlock> &block,
                                   bool force_processing,
                                   bool min_pow_checked) {
    bool new_block{false};
    const BlockHash hash = block->GetHash();
    force_processing |= m_v2_protocol_handler.IsFastSyncBlockRequested(hash);
    const bool accepted = m_chainman.ProcessNewBlock(
        block, force_processing, min_pow_checked, &new_block, m_avalanche);
    // AcceptBlock stores only bodies passing the normal ABC block checks.
    // PeelFastSyncBlock still performs the actual ConnectBlock/script checks;
    // receiving a body alone never certifies historical UTXO/script validity.
    if (accepted) {
        m_v2_protocol_handler.BlockDataReceived(hash);
        m_v2_protocol_handler.NotifyReversePeelBlockReceived(hash, block);
    }
    if (new_block) {
        node.m_last_block_time = GetTime<std::chrono::seconds>();
        // In case this block came from a different peer than we requested
        // from, we can erase the block request now anyway (as we just stored
        // this block to disk).
        LOCK(cs_main);
        RemoveBlockRequest(block->GetHash(), std::nullopt);
    } else {
        LOCK(cs_main);
        mapBlockSource.erase(block->GetHash());
    }
}

void PeerManagerImpl::PrepareMessageTurn(
    Span<CNode *const> nodes, const std::atomic<bool> &interrupt) {
    AssertLockHeld(g_msgproc_mutex);
    m_preverified_ava_signatures.clear();
    if (!m_avalanche || interrupt) return;

    // No timer, queue removal, vote registration, or CNode lifetime extends
    // beyond this turn. Duplicate parsing is bounded; normal dispatch remains
    // authoritative for syntax errors, peer attribution and poll validation.
    constexpr size_t MAX_SIGNATURES = 64;
    constexpr size_t MAX_MESSAGE_BYTES = 64 * 1024;
    constexpr size_t MAX_TOTAL_BYTES = 1024 * 1024;
    std::vector<std::pair<NodeId, PreverifiedAvaSignature>> candidates;
    candidates.reserve(MAX_SIGNATURES);
    lotus::v2::BatchSigCollector collector;
    collector.Reserve(MAX_SIGNATURES);
    size_t total_bytes = 0;
    size_t copied_heads = 0;
    for (CNode *node : nodes) {
        if (interrupt || copied_heads == MAX_SIGNATURES ||
            total_bytes == MAX_TOTAL_BYTES) break;
        if (node->fDisconnect || node->fPauseSend ||
            !node->fSuccessfullyConnected) continue;
        std::optional<CPubKey> key;
        {
            LOCK(node->cs_avalanche_pubkey);
            key = node->m_avalanche_pubkey;
        }
        if (!key) continue;
        auto data = node->CopyIsolatedMessage(
            NetMsgType::AVARESPONSE,
            std::min(MAX_MESSAGE_BYTES, MAX_TOTAL_BYTES - total_bytes));
        if (!data) continue;
        ++copied_heads;
        total_bytes += data->size();
        PreverifiedAvaSignature item{*key, {}, {}};
        try {
            avalanche::Response response;
            HashVerifier verifier(*data);
            verifier >> response;
            item.hash = verifier.GetHash();
            *data >> item.signature;
        } catch (const std::ios_base::failure &) {
            continue;
        }
        if (!collector.AddLegacySchnorr(
                std::span<const uint8_t>{item.pubkey.data(), item.pubkey.size()},
                std::span<const uint8_t>{item.signature.data(), item.signature.size()},
                item.hash.begin())) continue;
        candidates.emplace_back(node->GetId(), std::move(item));
    }
    if (candidates.size() < 2 || interrupt) return;
    const bool valid = collector.VerifyAll();
    const auto first_bad = valid ? std::optional<size_t>{}
                                 : collector.FirstFailingIndex();
    for (size_t i = 0; i < candidates.size() && !interrupt; ++i) {
        auto &[id, item] = candidates[i];
        const bool verified = valid || (first_bad && i < *first_bad) ||
            ((!first_bad || i > *first_bad) &&
             item.pubkey.VerifySchnorr(item.hash, item.signature));
        if (verified) m_preverified_ava_signatures.emplace(id, std::move(item));
    }
}

void PeerManagerImpl::ProcessAvaResponseBatch(
    const Config &config, CNode &pfrom, Peer &peer,
    std::vector<CNetMessage> &ava_batch,
    const std::atomic<bool> &interruptMsgProc) {
    AssertLockHeld(g_msgproc_mutex);
    if (ava_batch.empty()) {
        return;
    }
    if (!m_avalanche || ava_batch.size() == 1) {
        for (auto &msg : ava_batch) {
            if (interruptMsgProc || pfrom.fDisconnect) break;
            try {
                ProcessMessage(config, pfrom, msg.m_type, msg.m_recv,
                               msg.m_time, interruptMsgProc);
            } catch (const std::ios_base::failure &e) {
                LogDebug(BCLog::NET, "Malformed avaresponse from peer=%d: %s\n",
                         pfrom.GetId(), e.what());
                Misbehaving(peer, "malformed-ava-response");
            }
        }
        return;
    }

    std::optional<CPubKey> peer_pubkey;
    {
        LOCK(pfrom.cs_avalanche_pubkey);
        peer_pubkey = pfrom.m_avalanche_pubkey;
    }
    if (!peer_pubkey.has_value()) {
        for (auto &msg : ava_batch) {
            if (interruptMsgProc || pfrom.fDisconnect) break;
            try {
                ProcessMessage(config, pfrom, msg.m_type, msg.m_recv,
                               msg.m_time, interruptMsgProc);
            } catch (const std::ios_base::failure &e) {
                LogDebug(BCLog::NET, "Malformed avaresponse from peer=%d: %s\n",
                         pfrom.GetId(), e.what());
                Misbehaving(peer, "malformed-ava-response");
            }
        }
        return;
    }

    struct ParsedAvaResponse {
        avalanche::Response response;
        uint256 msg_hash;
        SchnorrSig sig;
        std::chrono::microseconds time_received;
    };

    std::vector<ParsedAvaResponse> parsed;
    parsed.reserve(ava_batch.size());
    lotus::v2::BatchSigCollector collector;
    collector.Reserve(ava_batch.size());
    bool all_added = true;

    for (CNetMessage &msg : ava_batch) {
        ParsedAvaResponse item;
        try {
            HashVerifier verifier(msg.m_recv);
            verifier >> item.response;
            item.msg_hash = verifier.GetHash();
            msg.m_recv >> item.sig;
        } catch (const std::ios_base::failure &e) {
            LogDebug(BCLog::NET, "Malformed avaresponse from peer=%d: %s\n",
                     pfrom.GetId(), e.what());
            Misbehaving(peer, "malformed-ava-response");
            continue;
        }
        item.time_received = msg.m_time;
        if (all_added &&
            !collector.AddLegacySchnorr(
                std::span<const uint8_t>{peer_pubkey->data(),
                                         peer_pubkey->size()},
                std::span<const uint8_t>{item.sig.data(), item.sig.size()},
                item.msg_hash.begin())) {
            all_added = false;
        }
        parsed.push_back(std::move(item));
    }

    const bool batch_valid = all_added && collector.VerifyAll();
    const std::optional<size_t> first_failing =
        (!batch_valid && all_added) ? collector.FirstFailingIndex()
                                    : std::nullopt;

    for (size_t i = 0; i < parsed.size(); ++i) {
        if (interruptMsgProc || pfrom.fDisconnect) {
            break;
        }
        bool sig_ok = false;
        if (batch_valid || (first_failing.has_value() && i < *first_failing)) {
            sig_ok = true;
        } else if (first_failing.has_value() && i == *first_failing) {
            sig_ok = false;
        } else {
            sig_ok = peer_pubkey->VerifySchnorr(parsed[i].msg_hash,
                                                parsed[i].sig);
        }

        if (!sig_ok) {
            Misbehaving(peer, "invalid-ava-response-signature");
            return;
        }

        m_preverified_ava_response.emplace(std::move(parsed[i].response));
        DataStream empty_recv{};
        ProcessMessage(config, pfrom, NetMsgType::AVARESPONSE, empty_recv,
                       parsed[i].time_received, interruptMsgProc);
        m_preverified_ava_response.reset();
    }
}

void PeerManagerImpl::ProcessMessage(
    const Config &config, CNode &pfrom, const std::string &msg_type,
    DataStream &vRecv, const std::chrono::microseconds time_received,
    const std::atomic<bool> &interruptMsgProc) {
    AssertLockHeld(g_msgproc_mutex);

    LogDebug(BCLog::NETDEBUG, "received: %s (%u bytes) peer=%d\n",
             SanitizeString(msg_type), vRecv.size(), pfrom.GetId());

    PeerRef peer = GetPeerRef(pfrom.GetId());
    if (peer == nullptr) {
        return;
    }

    if (!m_avalanche && IsAvalancheMessageType(msg_type)) {
        LogDebug(BCLog::AVALANCHE,
                 "Avalanche is not initialized, ignoring %s message\n",
                 msg_type);
        return;
    }

    if (msg_type == NetMsgType::VERSION) {
        // Each connection can only send one version message
        if (pfrom.nVersion != 0) {
            LogDebug(BCLog::NET, "redundant version message from peer=%d\n",
                     pfrom.GetId());
            return;
        }

        int64_t nTime;
        CService addrMe;
        uint64_t nNonce = 1;
        ServiceFlags nServices;
        int nVersion;
        std::string cleanSubVer;
        int starting_height = -1;
        bool fRelay = true;
        uint64_t nExtraEntropy = 1;

        vRecv >> nVersion >> Using<CustomUintFormatter<8>>(nServices) >> nTime;
        if (nTime < 0) {
            nTime = 0;
        }
        // Ignore the addrMe service bits sent by the peer
        vRecv.ignore(8);
        vRecv >> WithParams(CNetAddr::V1, addrMe);
        if (!pfrom.IsInboundConn()) {
            m_addrman.SetServices(pfrom.addr, nServices);
        }
        if (pfrom.ExpectServicesFromConn() &&
            !HasAllDesirableServiceFlags(nServices)) {
            LogDebug(BCLog::NET,
                     "peer=%d does not offer the expected services "
                     "(%08x offered, %08x expected); disconnecting\n",
                     pfrom.GetId(), nServices,
                     GetDesirableServiceFlags(nServices));
            pfrom.fDisconnect = true;
            return;
        }

        if (pfrom.IsAvalancheOutboundConnection() &&
            !(nServices & NODE_AVALANCHE)) {
            LogDebug(
                BCLog::AVALANCHE,
                "peer=%d does not offer the avalanche service; disconnecting\n",
                pfrom.GetId());
            pfrom.fDisconnect = true;
            return;
        }

        if (nVersion < MIN_PEER_PROTO_VERSION) {
            // disconnect from peers older than this proto version
            LogDebug(BCLog::NET,
                     "peer=%d using obsolete version %i; disconnecting\n",
                     pfrom.GetId(), nVersion);
            pfrom.fDisconnect = true;
            return;
        }

        if (!vRecv.empty()) {
            // The version message includes information about the sending node
            // which we don't use:
            //   - 8 bytes (service bits)
            //   - 16 bytes (ipv6 address)
            //   - 2 bytes (port)
            vRecv.ignore(26);
            vRecv >> nNonce;
        }
        if (!vRecv.empty()) {
            std::string strSubVer;
            vRecv >> LIMITED_STRING(strSubVer, MAX_SUBVERSION_LENGTH);
            cleanSubVer = SanitizeString(strSubVer);
        }
        if (!vRecv.empty()) {
            vRecv >> starting_height;
        }
        if (!vRecv.empty()) {
            vRecv >> fRelay;
        }
        if (!vRecv.empty()) {
            vRecv >> nExtraEntropy;
        }
        // Disconnect if we connected to ourself
        if (pfrom.IsInboundConn() && !m_connman.CheckIncomingNonce(nNonce)) {
            LogInfoEvent(BCLog::ALL, "peer_self_connection_detected",
                         "connected to self at {addr}, disconnecting")
                .Field(BCLog::LogField::Addr, pfrom.addr.ToStringAddrPort())
                .Field(BCLog::LogField::PeerId, pfrom.GetId());
            pfrom.fDisconnect = true;
            return;
        }

        if (pfrom.IsInboundConn() && addrMe.IsRoutable()) {
            SeenLocal(addrMe);
        }

        // Inbound peers send us their version message when they connect.
        // We send our version message in response.
        if (pfrom.IsInboundConn()) {
            PushNodeVersion(config, pfrom, *peer);
        }

        // Change version
        const int greatest_common_version =
            std::min(nVersion, PROTOCOL_VERSION);
        pfrom.SetCommonVersion(greatest_common_version);
        pfrom.nVersion = nVersion;

        MakeAndPushMessage(pfrom, NetMsgType::VERACK);

        // Signal ADDRv2 support (BIP155).
        MakeAndPushMessage(pfrom, NetMsgType::SENDADDRV2);

        pfrom.m_has_all_wanted_services =
            HasAllDesirableServiceFlags(nServices);
        peer->m_their_services = nServices;
        m_v2_protocol_handler.SetPeerServices(pfrom.GetId(), nServices);
        if (m_avalanche) m_avalanche->setNodeMempoolBatchServices(pfrom.GetId(), nServices);
        pfrom.SetAddrLocal(addrMe);
        {
            LOCK(pfrom.m_subver_mutex);
            pfrom.cleanSubVer = cleanSubVer;
        }
        peer->m_starting_height = starting_height;

        // Only initialize the m_tx_relay data structure if:
        // - this isn't an outbound block-relay-only connection; and
        // - this isn't an outbound feeler connection, and
        // - fRelay=true or we're offering NODE_BLOOM to this peer
        //   (NODE_BLOOM means that the peer may turn on tx relay later)
        if (!pfrom.IsBlockOnlyConn() && !pfrom.IsFeelerConn() &&
            (fRelay || (peer->m_our_services & NODE_BLOOM))) {
            auto *const tx_relay = peer->SetTxRelay();
            {
                LOCK(tx_relay->m_bloom_filter_mutex);
                // set to true after we get the first filter* message
                tx_relay->m_relay_txs = fRelay;
            }
            if (fRelay) {
                pfrom.m_relays_txs = true;
            }
        }

        pfrom.nRemoteHostNonce = nNonce;
        pfrom.nRemoteExtraEntropy = nExtraEntropy;

        // Potentially mark this peer as a preferred download peer.
        {
            LOCK(cs_main);
            CNodeState *state = State(pfrom.GetId());
            state->fPreferredDownload =
                (!pfrom.IsInboundConn() ||
                 pfrom.HasPermission(NetPermissionFlags::NoBan)) &&
                !pfrom.IsAddrFetchConn() && CanServeBlocks(*peer);
            peer->m_preferred_download.store(state->fPreferredDownload,
                                             std::memory_order_relaxed);
            m_num_preferred_download_peers += state->fPreferredDownload;
        }

        // Attempt to initialize address relay for outbound peers and use result
        // to decide whether to send GETADDR, so that we don't send it to
        // inbound or outbound block-relay-only peers.
        bool send_getaddr{false};
        if (!pfrom.IsInboundConn()) {
            send_getaddr = SetupAddressRelay(pfrom, *peer);
        }
        if (send_getaddr) {
            // Do a one-time address fetch to help populate/update our addrman.
            // If we're starting up for the first time, our addrman may be
            // pretty empty, so this mechanism is important to help us connect
            // to the network.
            // We skip this for block-relay-only peers. We want to avoid
            // potentially leaking addr information and we do not want to
            // indicate to the peer that we will participate in addr relay.
            MakeAndPushMessage(pfrom, NetMsgType::GETADDR);
            peer->m_getaddr_sent = true;
            // When requesting a getaddr, accept an additional MAX_ADDR_TO_SEND
            // addresses in response (bypassing the
            // MAX_ADDR_PROCESSING_TOKEN_BUCKET limit).
            WITH_LOCK(peer->m_addr_token_bucket_mutex,
                      peer->m_addr_token_bucket += m_opts.max_addr_to_send);
        }

        if (!pfrom.IsInboundConn()) {
            // For non-inbound connections, we update the addrman to record
            // connection success so that addrman will have an up-to-date
            // notion of which peers are online and available.
            //
            // While we strive to not leak information about block-relay-only
            // connections via the addrman, not moving an address to the tried
            // table is also potentially detrimental because new-table entries
            // are subject to eviction in the event of addrman collisions.  We
            // mitigate the information-leak by never calling
            // AddrMan::Connected() on block-relay-only peers; see
            // FinalizeNode().
            //
            // This moves an address from New to Tried table in Addrman,
            // resolves tried-table collisions, etc.
            m_addrman.Good(pfrom.addr);
        }

        std::string remoteAddr;
        if (fLogIPs) {
            remoteAddr = ", peeraddr=" + pfrom.addr.ToStringAddrPort();
        }

        LogDebug(BCLog::NET,
                 "receive version message: [%s] %s: version %d, blocks=%d, "
                 "us=%s, txrelay=%d, peer=%d%s\n",
                 pfrom.addr.ToStringAddrPort(), cleanSubVer, pfrom.nVersion,
                 peer->m_starting_height, addrMe.ToStringAddrPort(), fRelay,
                 pfrom.GetId(), remoteAddr);

        int64_t currentTime = GetTime();
        int64_t nTimeOffset = nTime - currentTime;
        pfrom.nTimeOffset = nTimeOffset;
        if (nTime < int64_t(m_chainparams.GenesisBlock().GetBlockTime())) {
            // Ignore time offsets that are improbable (before the Genesis
            // block) and may underflow our adjusted time.
            Misbehaving(*peer, "Ignoring invalid timestamp in version message");
        } else if (!pfrom.IsInboundConn()) {
            // Don't use timedata samples from inbound peers to make it
            // harder for others to tamper with our adjusted time.
            AddTimeData(pfrom.addr, nTimeOffset);
        }

        // Feeler connections exist only to verify if address is online.
        if (pfrom.IsFeelerConn()) {
            LogDebug(BCLog::NET,
                     "feeler connection completed peer=%d; disconnecting\n",
                     pfrom.GetId());
            pfrom.fDisconnect = true;
        }
        return;
    }

    if (pfrom.nVersion == 0) {
        // Must have a version message before anything else
        Misbehaving(*peer, "non-version message before version handshake");
        return;
    }

    if (msg_type == NetMsgType::VERACK) {
        if (pfrom.fSuccessfullyConnected) {
            LogDebug(BCLog::NET,
                     "ignoring redundant verack message from peer=%d\n",
                     pfrom.GetId());
            return;
        }

        if (!pfrom.IsInboundConn()) {
            LogInfoEvent(
                BCLog::ALL, "peer_outbound_connected",
                "New outbound peer connected: version: {version}, blocks={height}, peer={peer_id}{peer_address_suffix} ({conn_type})")
                .Field(BCLog::LogField::Version, pfrom.nVersion.load())
                .Field(BCLog::LogField::Height, peer->m_starting_height.load())
                .Field(BCLog::LogField::PeerId, pfrom.GetId())
                .Field(BCLog::LogField::PeerAddressSuffix,
                       (fLogIPs ? strprintf(", peeraddr=%s",
                                            pfrom.addr.ToStringAddrPort())
                                : ""))
                .Field(BCLog::LogField::ConnType,
                       pfrom.ConnectionTypeAsString())
                .Field(
                    BCLog::LogField::Addr,
                    (fLogIPs ? pfrom.addr.ToStringAddrPort() : std::string{}));
        }

        if (pfrom.GetCommonVersion() >= SHORT_IDS_BLOCKS_VERSION) {
            // Tell our peer we are willing to provide version 1
            // cmpctblocks. However, we do not request new block announcements
            // using cmpctblock messages. We send this to non-NODE NETWORK peers
            // as well, because they may wish to request compact blocks from us.
            MakeAndPushMessage(pfrom, NetMsgType::SENDCMPCT,
                               /*high_bandwidth=*/false,
                               /*version=*/CMPCTBLOCKS_VERSION);
        }

        // Offer Nucleation relay features to transaction relay peers that say
        // they understand them. A stock peer doesn't set this service bit, so
        // it never receives a message it doesn't know.
        if (OurTxRelayFeatures() != 0 && peer->GetTxRelay() &&
            !pfrom.IsBlockOnlyConn() &&
            (peer->m_their_services & NODE_TXRELAY_SHORTIDS)) {
            MakeAndPushMessage(pfrom, NetMsgType::SENDINVSHORT,
                               txrelay::SENDINVSHORT_VERSION,
                               OurTxRelayFeatures());
        }

        if (m_avalanche) {
            if (m_avalanche->sendHello(&pfrom)) {
                auto localProof = m_avalanche->getLocalProof();

                if (localProof) {
                    AddKnownProof(*peer, localProof->getId());
                    // Add our proof id to the list or the recently announced
                    // proof INVs to this peer. This is used for filtering which
                    // INV can be requested for download.
                    peer->m_proof_relay->AddRecentlyAnnouncedProof(
                        localProof->getId());
                }
            }
        }

        if (auto tx_relay = peer->GetTxRelay()) {
            // `TxRelay::m_tx_inventory_to_send` must be empty before the
            // version handshake is completed as `TxRelay::m_relay_ready` is
            // first set in `SendMessages` after the verack is received. Any
            // transactions received during the version handshake would
            // otherwise be advertised as soon as it completes, potentially
            // leaking the time of arrival to a spy.
            Assume(WITH_LOCK(tx_relay->m_tx_inventory_mutex,
                             return tx_relay->m_tx_inventory_to_send.Empty() &&
                                    !tx_relay->m_relay_ready));
        }

        if (auto *metrics{node::GetNodeMetrics()};
            metrics && pfrom.m_metrics_connected_at !=
                           std::chrono::steady_clock::time_point{}) {
            metrics->p2p_handshake_seconds.RecordDuration(
                std::chrono::steady_clock::now() - pfrom.m_metrics_connected_at,
                metrics->DirectionTransportSeries(pfrom.IsInboundConn(),
                                                  pfrom.MetricTransport()));
        }
        pfrom.fSuccessfullyConnected = true;
        return;
    }

    if (!pfrom.fSuccessfullyConnected) {
        // Must have a verack message before anything else
        Misbehaving(*peer, "non-verack message before version handshake");
        return;
    }

    if (auto *snowstorm{node::GetSnowstorm()};
        snowstorm && node::IsSnowstormMessage(msg_type)) {
        if (!(peer->m_txrelay_features & txrelay::TXRELAY_SNOWSTORM)) return;
        if (msg_type == node::SNOWSTORM_MSG_STATE) {
            if (vRecv.size() != 1) {
                Misbehaving(*peer, "malformed-ssstate");
                return;
            }
            uint8_t flags;
            vRecv >> flags;
            // Past initial block download is for good. Clearing it wouldn't undo
            // the announcement to the host, so it isn't undone at all.
            if (flags & node::SNOWSTORM_STATE_READY) peer->m_snowstorm_peer_ready = true;
            peer->m_snowstorm_peer_exclusive = flags & node::SNOWSTORM_STATE_EXCLUSIVE;
            MaybeAnnounceSnowstormPeer(pfrom, *peer);
            return;
        }
        if (auto reason{snowstorm->OnMessage(pfrom.GetId(), msg_type, vRecv)}) {
            Misbehaving(*peer, *reason);
        }
        return;
    }

    if (m_full_recon.Handle(pfrom, msg_type, vRecv, time_received)) return;

    if (m_v2_protocol_handler.TryHandleMessage(pfrom, msg_type, vRecv,
                                               time_received)) {
        if (msg_type == NetMsgType::MINEDHEADER ||
            msg_type == NetMsgType::SEALEDHEADER ||
            msg_type == NetMsgType::SEALEDBLOCK) {
            if (auto known_hash =
                    m_v2_protocol_handler.GetLastPeerKnownBlock(pfrom.GetId())) {
                LOCK(cs_main);
                UpdateBlockAvailability(pfrom.GetId(), *known_hash);
            }
        }
        return;
    }

    if (msg_type == NetMsgType::ADDR || msg_type == NetMsgType::ADDRV2) {
        const auto ser_params{
            msg_type == NetMsgType::ADDRV2
                ?
                // Set V2 param so that the CNetAddr and CAddress unserialize
                // methods know that an address in v2 format is coming.
                CAddress::V2_NETWORK
                : CAddress::V1_NETWORK,
        };

        std::vector<CAddress> vAddr;

        vRecv >> WithParams(ser_params, vAddr);

        if (!SetupAddressRelay(pfrom, *peer)) {
            LogDebug(BCLog::NET, "ignoring %s message from %s peer=%d\n",
                     msg_type, pfrom.ConnectionTypeAsString(), pfrom.GetId());
            return;
        }

        if (vAddr.size() > m_opts.max_addr_to_send) {
            Misbehaving(*peer, strprintf("%s message size = %u", msg_type,
                                         vAddr.size()));
            return;
        }

        // Store the new addresses
        std::vector<CAddress> vAddrOk;
        const auto current_a_time{Now<NodeSeconds>()};

        // Update/increment addr rate limiting bucket.
        const auto current_time = GetTime<std::chrono::microseconds>();
        {
            LOCK(peer->m_addr_token_bucket_mutex);
            if (peer->m_addr_token_bucket < MAX_ADDR_PROCESSING_TOKEN_BUCKET) {
                // Don't increment bucket if it's already full
                const auto time_diff =
                    std::max(current_time - peer->m_addr_token_timestamp, 0us);
                const double increment =
                    CountSecondsDouble(time_diff) * MAX_ADDR_RATE_PER_SECOND;
                peer->m_addr_token_bucket =
                    std::min<double>(peer->m_addr_token_bucket + increment,
                                     MAX_ADDR_PROCESSING_TOKEN_BUCKET);
            }
        }
        peer->m_addr_token_timestamp = current_time;

        const bool rate_limited =
            !pfrom.HasPermission(NetPermissionFlags::Addr);
        uint64_t num_proc = 0;
        uint64_t num_rate_limit = 0;
        Shuffle(vAddr.begin(), vAddr.end(), m_rng);
        for (CAddress &addr : vAddr) {
            if (interruptMsgProc) {
                return;
            }

            {
                LOCK(peer->m_addr_token_bucket_mutex);
                // Apply rate limiting.
                if (peer->m_addr_token_bucket < 1.0) {
                    if (rate_limited) {
                        ++num_rate_limit;
                        continue;
                    }
                } else {
                    peer->m_addr_token_bucket -= 1.0;
                }
            }

            // We only bother storing full nodes, though this may include things
            // which we would not make an outbound connection to, in part
            // because we may make feeler connections to them.
            if (!MayHaveUsefulAddressDB(addr.nServices) &&
                !HasAllDesirableServiceFlags(addr.nServices)) {
                continue;
            }

            if (addr.nTime <= NodeSeconds{100000000s} ||
                addr.nTime > current_a_time + 10min) {
                addr.nTime = current_a_time - 5 * 24h;
            }
            AddAddressKnown(*peer, addr);
            if (m_banman &&
                (m_banman->IsDiscouraged(addr) || m_banman->IsBanned(addr))) {
                // Do not process banned/discouraged addresses beyond
                // remembering we received them
                continue;
            }
            ++num_proc;
            bool fReachable = IsReachable(addr);
            if (addr.nTime > current_a_time - 10min && !peer->m_getaddr_sent &&
                vAddr.size() <= 10 && addr.IsRoutable()) {
                // Relay to a limited number of other nodes
                RelayAddress(pfrom.GetId(), addr, fReachable);
            }
            // Do not store addresses outside our network
            if (fReachable) {
                vAddrOk.push_back(addr);
            }
        }
        peer->m_addr_processed += num_proc;
        peer->m_addr_rate_limited += num_rate_limit;
        LogDebug(BCLog::NET,
                 "Received addr: %u addresses (%u processed, %u rate-limited) "
                 "from peer=%d\n",
                 vAddr.size(), num_proc, num_rate_limit, pfrom.GetId());

        m_addrman.Add(vAddrOk, pfrom.addr, 2h);
        if (vAddr.size() < 1000) {
            peer->m_getaddr_sent = false;
        }

        // AddrFetch: Require multiple addresses to avoid disconnecting on
        // self-announcements
        if (pfrom.IsAddrFetchConn() && vAddr.size() > 1) {
            LogDebug(BCLog::NET,
                     "addrfetch connection completed peer=%d; disconnecting\n",
                     pfrom.GetId());
            pfrom.fDisconnect = true;
        }
        return;
    }

    if (msg_type == NetMsgType::SENDADDRV2) {
        peer->m_wants_addrv2 = true;
        return;
    }


    if (msg_type == NetMsgType::SENDHEADERS) {
        peer->m_prefers_headers = true;
        return;
    }

    if (msg_type == NetMsgType::SENDINVSHORT) {
        uint32_t version{0};
        uint64_t flags{0};
        vRecv >> version >> flags;
        // Any version: flags are only ever added, each with its meaning.
        peer->m_txrelay_features =
            peer->GetTxRelay() && !pfrom.IsBlockOnlyConn()
                ? flags & OurTxRelayFeatures()
                : 0;
        m_full_recon.SetPeer(pfrom.GetId(),
            peer->m_txrelay_features & txrelay::TXRELAY_FULL_MEMPOOL);
        // Local opt-in, compact-block negotiation and permissions cannot prove
        // that the remote peer understands our private block/transaction wire.
        m_v2_protocol_handler.SetHighBandwidthShortTxPeer(
            pfrom.GetId(), peer->m_txrelay_features &
                               txrelay::TXRELAY_HIGH_BANDWIDTH);
        MaybeAnnounceSnowstormPeer(pfrom, *peer);
        LogDebug(BCLog::NET, "sendinvshort version=%u flags=%u peer=%d\n",
                 version, flags, pfrom.GetId());
        return;
    }

    if (msg_type == NetMsgType::INVSHORT) {
        uint256 epoch_id;
        std::vector<uint64_t> short_ids;
        vRecv >> epoch_id >> short_ids;
        if (short_ids.size() > MAX_INV_SZ) {
            Misbehaving(*peer, strprintf("invshort message size = %u",
                                         short_ids.size()));
            return;
        }
        if (!(peer->m_txrelay_features & txrelay::TXRELAY_INVSHORT)) {
            LogDebug(BCLog::NET, "unexpected invshort from peer=%d\n",
                     pfrom.GetId());
            return;
        }
        if (RejectIncomingTxs(pfrom)) {
            LogDebug(BCLog::NET,
                     "invshort sent in violation of protocol, disconnecting "
                     "peer=%d\n",
                     pfrom.GetId());
            pfrom.fDisconnect = true;
            return;
        }
        if (m_chainman.IsInitialBlockDownload()) {
            return;
        }
        if (!m_txrelay_index.FindEpoch(epoch_id)) {
            // Perhaps the peer is on a tip we have but not yet re-keyed for.
            UpdateRelayEpoch();
            if (!m_txrelay_index.FindEpoch(epoch_id)) {
                LogDebug(BCLog::NET,
                         "invshort for unknown epoch %s from peer=%d\n",
                         epoch_id.ToString(), pfrom.GetId());
                return;
            }
        }
        const auto current_time{GetTime<std::chrono::microseconds>()};
        std::vector<TxId> have;
        std::vector<TxId> known_txids;
        std::vector<TxId> missing_req_keys;
        uint64_t in_flight{0};
        known_txids.reserve(short_ids.size());
        missing_req_keys.reserve(short_ids.size());
        for (const uint64_t short_id : short_ids) {
            if (interruptMsgProc) {
                return;
            }
            have.clear();
            if (m_txrelay_index.Find(epoch_id, short_id, &have) ==
                txrelay::TxRelayIndex::Lookup::HAVE) {
                for (const TxId &txid : have) {
                    known_txids.push_back(txid);
                }
                continue;
            }
            const TxId req_key{txrelay::ShortIdRequestKey(epoch_id, short_id)};
            missing_req_keys.emplace_back(req_key);
            // A body being admitted is known to this peer too. The announcement
            // is still recorded below: admission may yet fail. An ambiguous key
            // cannot name a transaction.
            if (const auto it{m_tx_admission_inflight_shortids.find(req_key)};
                it != m_tx_admission_inflight_shortids.end()) {
                ++in_flight;
                if (it->second.refs == 1) {
                    known_txids.push_back(it->second.txid);
                }
            }
        }
        if (!known_txids.empty()) {
            if (auto *tx_relay = peer->GetTxRelay()) {
                LOCK(tx_relay->m_tx_inventory_mutex);
                for (const TxId &txid : known_txids) {
                    tx_relay->m_tx_inventory_known_filter.insert(txid);
                }
                if (!tx_relay->m_tx_inventory_to_send.Empty()) {
                    for (const TxId &txid : known_txids) {
                        tx_relay->m_tx_inventory_to_send.Erase(txid);
                    }
                }
            }
        }
        const uint64_t missing{missing_req_keys.size() - in_flight};
        if (!missing_req_keys.empty()) {
            const bool preferred =
                peer->m_preferred_download.load(std::memory_order_relaxed);
            LOCK(cs_txrequest);
            for (const TxId &req_key : missing_req_keys) {
                if (interruptMsgProc) {
                    return;
                }
                if (TooManyAnnouncements(pfrom, m_txrequest,
                                         SHORTID_REQUEST_PARAMS)) {
                    break;
                }
                auto reqtime = ComputeRequestTime(pfrom, m_txrequest,
                                                  SHORTID_REQUEST_PARAMS,
                                                  current_time, preferred);
                m_txrequest.ReceivedInv(pfrom.GetId(), req_key, preferred,
                                        reqtime);
            }
        }
        if (auto *m{node::GetNodeMetrics()}) {
            m->txrelay_announce_recv.Add(size_t(node::TxRelayKind::SHORT),
                                         short_ids.size());
            m->txrelay_announce_dup.Add(size_t(node::TxRelayKind::SHORT),
                                        short_ids.size() - missing);
        }
        LogEvent(BCLog::TXRELAY, "peer_invshort_received",
                 "invshort from peer={peer_id}: {count} short ids, "
                 "{missing} new")
            .Field(BCLog::LogField::PeerId, pfrom.GetId())
            .Field(BCLog::LogField::Count, uint64_t(short_ids.size()))
            .Field(BCLog::LogField::Missing, missing);
        return;
    }

    if (msg_type == NetMsgType::SENDCMPCT) {
        bool sendcmpct_hb{false};
        uint64_t sendcmpct_version{0};
        vRecv >> sendcmpct_hb >> sendcmpct_version;

        if (sendcmpct_version != CMPCTBLOCKS_VERSION) {
            return;
        }

        LOCK(cs_main);
        CNodeState *nodestate = State(pfrom.GetId());
        nodestate->m_provides_cmpctblocks = true;
        nodestate->m_requested_hb_cmpctblocks = sendcmpct_hb;
        // save whether peer selects us as BIP152 high-bandwidth peer
        // (receiving sendcmpct(1) signals high-bandwidth,
        // sendcmpct(0) low-bandwidth)
        pfrom.m_bip152_highbandwidth_from = sendcmpct_hb;
        return;
    }

    if (msg_type == NetMsgType::INV) {
        std::vector<CInv> vInv;
        vRecv >> vInv;
        if (vInv.size() > MAX_INV_SZ) {
            Misbehaving(*peer, strprintf("inv message size = %u", vInv.size()));
            return;
        }

        const bool reject_tx_invs{RejectIncomingTxs(pfrom)};

        const auto current_time{GetTime<std::chrono::microseconds>()};
        std::optional<BlockHash> best_block;

        auto logInv = [&](const CInv &inv, bool fAlreadyHave) {
            LogDebug(BCLog::NET, "got inv: %s  %s peer=%d\n", inv.ToString(),
                     fAlreadyHave ? "have" : "new", pfrom.GetId());
        };

        for (CInv &inv : vInv) {
            if (interruptMsgProc) {
                return;
            }

            if (inv.IsMsgStakeContender()) {
                // Ignore invs with stake contenders. This type is only used for
                // polling.
                continue;
            }

            if (inv.IsMsgBlk()) {
                LOCK(cs_main);
                const bool fAlreadyHave = AlreadyHaveBlock(BlockHash(inv.hash));
                logInv(inv, fAlreadyHave);

                BlockHash hash{inv.hash};
                UpdateBlockAvailability(pfrom.GetId(), hash);
                if (!fAlreadyHave && !m_chainman.m_blockman.LoadingBlocks() &&
                    !IsBlockRequested(hash)) {
                    // Headers-first is the primary method of announcement on
                    // the network. If a node fell back to sending blocks by
                    // inv, it may be for a re-org, or because we haven't
                    // completed initial headers sync. The final block hash
                    // provided should be the highest, so send a getheaders and
                    // then fetch the blocks we need to catch up.
                    best_block = std::move(hash);
                }

                continue;
            }

            if (inv.IsMsgProof()) {
                if (!m_avalanche) {
                    continue;
                }
                const avalanche::ProofId proofid(inv.hash);
                const bool fAlreadyHave = AlreadyHaveProof(proofid);
                logInv(inv, fAlreadyHave);
                AddKnownProof(*peer, proofid);

                if (!fAlreadyHave && m_avalanche &&
                    !m_chainman.IsInitialBlockDownload()) {
                    const bool preferred = isPreferredDownloadPeer(pfrom);

                    LOCK(cs_proofrequest);
                    AddProofAnnouncement(pfrom, proofid, current_time,
                                         preferred);
                }
                continue;
            }

            if (inv.IsMsgTx()) {
                const TxId txid(inv.hash);
                const bool fAlreadyHave =
                    AlreadyHaveTx(txid, /*include_reconsiderable=*/true);
                logInv(inv, fAlreadyHave);
                if (auto *m{node::GetNodeMetrics()}) {
                    m->txrelay_announce_recv.Add(
                        size_t(node::TxRelayKind::FULL));
                    if (fAlreadyHave) {
                        m->txrelay_announce_dup.Add(
                            size_t(node::TxRelayKind::FULL));
                    }
                }

                AddKnownTx(*peer, txid);
                if (reject_tx_invs) {
                    LogEvent(BCLog::NET, "relay_transaction_inv_violation",
                        "transaction ({txid}) inv sent in violation of "
                        "protocol, disconnecting peer={peer_id}")
                    .Field(BCLog::LogField::TxId, txid)
                    .Field(BCLog::LogField::PeerId, pfrom.GetId());
                    pfrom.fDisconnect = true;
                    return;
                } else if (!fAlreadyHave &&
                           !m_chainman.IsInitialBlockDownload()) {
                    AddTxAnnouncement(pfrom, txid, current_time);
                }

                continue;
            }

            LogDebug(BCLog::NET,
                     "Unknown inv type \"%s\" received from peer=%d\n",
                     inv.ToString(), pfrom.GetId());
        }

        if (best_block) {
            // If we haven't started initial headers-sync with this peer, then
            // consider sending a getheaders now. On initial startup, there's a
            // reliability vs bandwidth tradeoff, where we are only trying to do
            // initial headers sync with one peer at a time, with a long
            // timeout (at which point, if the sync hasn't completed, we will
            // disconnect the peer and then choose another). In the meantime,
            // as new blocks are found, we are willing to add one new peer per
            // block to sync with as well, to sync quicker in the case where
            // our initial peer is unresponsive (but less bandwidth than we'd
            // use if we turned on sync with all peers).
            LOCK(::cs_main);
            CNodeState &state{*Assert(State(pfrom.GetId()))};
            if (state.fSyncStarted ||
                (!peer->m_inv_triggered_getheaders_before_sync &&
                 *best_block != m_last_block_inv_triggering_headers_sync)) {
                if (MaybeSendGetHeaders(
                        pfrom, GetLocator(m_chainman.m_best_header), *peer)) {
                    LogDebug(BCLog::NET, "getheaders (%d) %s to peer=%d\n",
                             m_chainman.m_best_header->nHeight,
                             best_block->ToString(), pfrom.GetId());
                }
                if (!state.fSyncStarted) {
                    peer->m_inv_triggered_getheaders_before_sync = true;
                    // Update the last block hash that triggered a new headers
                    // sync, so that we don't turn on headers sync with more
                    // than 1 new peer every new block.
                    m_last_block_inv_triggering_headers_sync = *best_block;
                }
            }
        }

        return;
    }

    if (msg_type == NetMsgType::GETDATA) {
        std::vector<CInv> vInv;
        vRecv >> vInv;
        if (vInv.size() > MAX_INV_SZ) {
            Misbehaving(*peer,
                        strprintf("getdata message size = %u", vInv.size()));
            return;
        }

        LogDebug(BCLog::NET, "received getdata (%u invsz) peer=%d\n",
                 vInv.size(), pfrom.GetId());

        if (vInv.size() > 0) {
            LogDebug(BCLog::NET, "received getdata for: %s peer=%d\n",
                     vInv[0].ToString(), pfrom.GetId());
        }

        {
            LOCK(peer->m_getdata_requests_mutex);
            peer->m_getdata_requests.insert(peer->m_getdata_requests.end(),
                                            vInv.begin(), vInv.end());
            ProcessGetData(config, pfrom, *peer, interruptMsgProc);
        }

        return;
    }

    if (msg_type == NetMsgType::GETBLOCKS) {
        CBlockLocator locator;
        uint256 hashStop;
        vRecv >> locator >> hashStop;

        if (locator.vHave.size() > MAX_LOCATOR_SZ) {
            LogDebug(BCLog::NET,
                     "getblocks locator size %lld > %d, disconnect peer=%d\n",
                     locator.vHave.size(), MAX_LOCATOR_SZ, pfrom.GetId());
            pfrom.fDisconnect = true;
            return;
        }

        // We might have announced the currently-being-connected tip using a
        // compact block, which resulted in the peer sending a getblocks
        // request, which we would otherwise respond to without the new block.
        // To avoid this situation we simply verify that we are on our best
        // known chain now. This is super overkill, but we handle it better
        // for getheaders requests, and there are no known nodes which support
        // compact blocks but still use getblocks to request blocks.
        {
            std::shared_ptr<const CBlock> a_recent_block;
            {
                LOCK(m_most_recent_block_mutex);
                a_recent_block = m_most_recent_block;
            }
            BlockValidationState state;
            if (!m_chainman.ActiveChainstate().ActivateBestChain(
                    state, a_recent_block, m_avalanche)) {
                LogDebug(BCLog::NET, "failed to activate chain (%s)\n",
                         state.ToString());
            }
        }

        LOCK(cs_main);

        // Find the last block the caller has in the main chain
        const CBlockIndex *pindex =
            m_chainman.ActiveChainstate().FindForkInGlobalIndex(locator);

        // Send the rest of the chain
        if (pindex) {
            pindex = m_chainman.ActiveChain().Next(pindex);
        }
        int nLimit = 500;
        LogDebug(BCLog::NET, "getblocks %d to %s limit %d from peer=%d\n",
                 (pindex ? pindex->nHeight : -1),
                 hashStop.IsNull() ? "end" : hashStop.ToString(), nLimit,
                 pfrom.GetId());
        for (; pindex; pindex = m_chainman.ActiveChain().Next(pindex)) {
            if (pindex->GetBlockHash() == hashStop) {
                LogEvent(BCLog::NET, "relay_getblocks_stopped",
                         "  getblocks stopping at {height} {block_hash}")
                    .Field(BCLog::LogField::Height, pindex->nHeight)
                    .Field(BCLog::LogField::BlockHash, pindex->GetBlockHash());
                break;
            }
            // If pruning, don't inv blocks unless we have on disk and are
            // likely to still have for some reasonable time window (1 hour)
            // that block relay might require.
            const int nPrunedBlocksLikelyToHave =
                MIN_BLOCKS_TO_KEEP -
                3600 / m_chainparams.GetConsensus().nPowTargetSpacing;
            if (m_chainman.m_blockman.IsPruneMode() &&
                (!pindex->nStatus.hasData() ||
                 pindex->nHeight <= m_chainman.ActiveChain().Tip()->nHeight -
                                        nPrunedBlocksLikelyToHave)) {
                LogEvent(
                    BCLog::NET, "relay_getblocks_pruned",
                    " getblocks stopping, pruned or too old block at {height}"
                    " {block_hash}")
                    .Field(BCLog::LogField::Height, pindex->nHeight)
                    .Field(BCLog::LogField::BlockHash, pindex->GetBlockHash());
                break;
            }
            WITH_LOCK(
                peer->m_block_inv_mutex,
                peer->m_blocks_for_inv_relay.push_back(pindex->GetBlockHash()));
            if (--nLimit <= 0) {
                // When this block is requested, we'll send an inv that'll
                // trigger the peer to getblocks the next batch of inventory.
                LogEvent(BCLog::NET, "relay_getblocks_limit",
                         "  getblocks stopping at limit {height} {block_hash}")
                    .Field(BCLog::LogField::Height, pindex->nHeight)
                    .Field(BCLog::LogField::BlockHash, pindex->GetBlockHash());
                WITH_LOCK(peer->m_block_inv_mutex, {
                    peer->m_continuation_block = pindex->GetBlockHash();
                });
                break;
            }
        }
        return;
    }

    if (msg_type == NetMsgType::GETBLOCKTXN) {
        BlockTransactionsRequest req;
        vRecv >> req;

        std::shared_ptr<const CBlock> recent_block;
        {
            LOCK(m_most_recent_block_mutex);
            if (m_most_recent_block_hash == req.blockhash) {
                recent_block = m_most_recent_block;
            }
            // Unlock m_most_recent_block_mutex to avoid cs_main lock inversion
        }
        if (recent_block) {
            SendBlockTransactions(pfrom, *peer, *recent_block, req);
            return;
        }

        FlatFilePos block_pos{};
        {
            LOCK(cs_main);

            const CBlockIndex *pindex =
                m_chainman.m_blockman.LookupBlockIndex(req.blockhash);
            if (!pindex || !pindex->nStatus.hasData()) {
                LogDebug(
                    BCLog::NET,
                    "Peer %d sent us a getblocktxn for a block we don't have\n",
                    pfrom.GetId());
                return;
            }

            if (pindex->nHeight >=
                m_chainman.ActiveChain().Height() - MAX_BLOCKTXN_DEPTH) {
                block_pos = pindex->GetBlockPos();
            }
        }

        if (!block_pos.IsNull()) {
            CBlock block;
            const bool ret{m_chainman.m_blockman.ReadBlock(block, block_pos)};
            // If height is above MAX_BLOCKTXN_DEPTH then this block cannot get
            // pruned after we release cs_main above, so this read should never
            // fail.
            if (!ret) {
                LogErrorEvent(
                    BCLog::ALL, "relay_getblocktxn_read_failed",
                    "getblocktxn: block read failed for block {block_hash}")
                    .Field(BCLog::LogField::BlockHash, req.blockhash);
                // Nothing to do here
                return;
            }

            SendBlockTransactions(pfrom, *peer, block, req);
            return;
        }

        // If an older block is requested (should never happen in practice,
        // but can happen in tests) send a block response instead of a
        // blocktxn response. Sending a full block response instead of a
        // small blocktxn response is preferable in the case where a peer
        // might maliciously send lots of getblocktxn requests to trigger
        // expensive disk reads, because it will require the peer to
        // actually receive all the data read from disk over the network.
        LogDebug(BCLog::NET,
                 "Peer %d sent us a getblocktxn for a block > %i deep\n",
                 pfrom.GetId(), MAX_BLOCKTXN_DEPTH);
        CInv inv;
        inv.type = MSG_BLOCK;
        inv.hash = req.blockhash;
        WITH_LOCK(peer->m_getdata_requests_mutex,
                  peer->m_getdata_requests.push_back(inv));
        // The message processing loop will go around again (without pausing)
        // and we'll respond then (without cs_main)
        return;
    }

    if (msg_type == NetMsgType::GETHEADERS) {
        CBlockLocator locator;
        BlockHash hashStop;
        vRecv >> locator >> hashStop;

        if (locator.vHave.size() > MAX_LOCATOR_SZ) {
            LogDebug(BCLog::NET,
                     "getheaders locator size %lld > %d, disconnect peer=%d\n",
                     locator.vHave.size(), MAX_LOCATOR_SZ, pfrom.GetId());
            pfrom.fDisconnect = true;
            return;
        }

        if (m_chainman.m_blockman.LoadingBlocks()) {
            LogDebug(
                BCLog::NET,
                "Ignoring getheaders from peer=%d while importing/reindexing\n",
                pfrom.GetId());
            return;
        }

        LOCK(cs_main);

        // Note that if we were to be on a chain that forks from the
        // checkpointed chain, then serving those headers to a peer that has
        // seen the checkpointed chain would cause that peer to disconnect us.
        // Requiring that our chainwork exceed the minimum chainwork is a
        // protection against being fed a bogus chain when we started up for
        // the first time and getting partitioned off the honest network for
        // serving that chain to others.
        if (m_chainman.ActiveTip() == nullptr ||
            (m_chainman.ActiveTip()->nChainWork <
                 m_chainman.MinimumChainWork() &&
             !pfrom.HasPermission(NetPermissionFlags::Download))) {
            LogDebug(BCLog::NET,
                     "Ignoring getheaders from peer=%d because active chain "
                     "has too little work; sending empty response\n",
                     pfrom.GetId());
            // Just respond with an empty headers message, to tell the peer to
            // go away but not treat us as unresponsive.
            MakeAndPushMessage(pfrom, NetMsgType::HEADERS,
                               std::vector<CBlockHeader>());
            return;
        }

        CNodeState *nodestate = State(pfrom.GetId());
        const CBlockIndex *pindex = nullptr;
        if (locator.IsNull()) {
            // If locator is null, return the hashStop block
            pindex = m_chainman.m_blockman.LookupBlockIndex(hashStop);
            if (!pindex) {
                return;
            }

            if (!BlockRequestAllowed(pindex)) {
                LogDebug(BCLog::NET,
                         "%s: ignoring request from peer=%i for old block "
                         "header that isn't in the main chain\n",
                         __func__, pfrom.GetId());
                return;
            }
        } else {
            // Find the last block the caller has in the main chain
            pindex =
                m_chainman.ActiveChainstate().FindForkInGlobalIndex(locator);
            if (pindex) {
                pindex = m_chainman.ActiveChain().Next(pindex);
            }
        }

        std::vector<CBlockHeader> vHeaders;
        int nLimit = MAX_HEADERS_RESULTS;
        LogDebug(BCLog::NET, "getheaders %d to %s from peer=%d\n",
                 (pindex ? pindex->nHeight : -1),
                 hashStop.IsNull() ? "end" : hashStop.ToString(),
                 pfrom.GetId());
        for (; pindex; pindex = m_chainman.ActiveChain().Next(pindex)) {
            vHeaders.push_back(pindex->GetBlockHeader());
            if (--nLimit <= 0 || pindex->GetBlockHash() == hashStop) {
                break;
            }
        }
        // pindex can be nullptr either if we sent
        // m_chainman.ActiveChain().Tip() OR if our peer has
        // m_chainman.ActiveChain().Tip() (and thus we are sending an empty
        // headers message). In both cases it's safe to update
        // pindexBestHeaderSent to be our tip.
        //
        // It is important that we simply reset the BestHeaderSent value here,
        // and not max(BestHeaderSent, newHeaderSent). We might have announced
        // the currently-being-connected tip using a compact block, which
        // resulted in the peer sending a headers request, which we respond to
        // without the new block. By resetting the BestHeaderSent, we ensure we
        // will re-announce the new block via headers (or compact blocks again)
        // in the SendMessages logic.
        nodestate->pindexBestHeaderSent =
            pindex ? pindex : m_chainman.ActiveChain().Tip();
        MakeAndPushMessage(pfrom, NetMsgType::HEADERS, vHeaders);
        return;
    }

    if (msg_type == NetMsgType::TX) {
        if (RejectIncomingTxs(pfrom)) {
            LogEvent(BCLog::NET, "relay_transaction_message_violation",
                "transaction sent in violation of protocol peer={peer_id}")
            .Field(BCLog::LogField::PeerId, pfrom.GetId());
            pfrom.fDisconnect = true;
            return;
        }

        // Stop processing the transaction early if we are still in IBD since we
        // don't have enough information to validate it yet. Sending unsolicited
        // transactions is not considered a protocol violation, so don't punish
        // the peer.
        if (m_chainman.IsInitialBlockDownload()) {
            return;
        }

        CTransactionRef ptx;
        vRecv >> ptx;
        ProcessSingleTx(pfrom, *peer, ptx);
        return;
    }

    if (msg_type == NetMsgType::CMPCTBLOCK) {
        // Ignore cmpctblock received while importing
        if (m_chainman.m_blockman.LoadingBlocks()) {
            LogDebug(BCLog::NET,
                     "Unexpected cmpctblock message received from peer %d\n",
                     pfrom.GetId());
            return;
        }

        CBlockHeaderAndShortTxIDs cmpctblock;
        try {
            vRecv >> cmpctblock;
        } catch (std::ios_base::failure &e) {
            // This block has non contiguous or overflowing indexes
            Misbehaving(*peer, "cmpctblock-bad-indexes");
            return;
        }

        bool received_new_header = false;
        const auto blockhash = cmpctblock.header.GetHash();

        {
            LOCK(cs_main);

            const CBlockIndex *prev_block =
                m_chainman.m_blockman.LookupBlockIndex(
                    cmpctblock.header.hashPrevBlock);
            if (!prev_block) {
                // Doesn't connect (or is genesis), instead of DoSing in
                // AcceptBlockHeader, request deeper headers
                if (!m_chainman.IsInitialBlockDownload()) {
                    MaybeSendGetHeaders(
                        pfrom, GetLocator(m_chainman.m_best_header), *peer);
                }
                return;
            }
            if (prev_block->nChainWork +
                    CalculateClaimedHeadersWork({cmpctblock.header}) <
                GetAntiDoSWorkThreshold()) {
                // If we get a low-work header in a compact block, we can ignore
                // it.
                LogDebug(BCLog::NET,
                         "Ignoring low-work compact block from peer %d\n",
                         pfrom.GetId());
                return;
            }

            if (!m_chainman.m_blockman.LookupBlockIndex(blockhash)) {
                received_new_header = true;
            }
        }

        const CBlockIndex *pindex = nullptr;
        BlockValidationState state;
        if (!m_chainman.ProcessNewBlockHeaders({cmpctblock.header},
                                               /*min_pow_checked=*/true, state,
                                               &pindex)) {
            if (state.IsInvalid()) {
                MaybePunishNodeForBlock(pfrom.GetId(), state,
                                        /*via_compact_block*/ true,
                                        "invalid header via cmpctblock");
                return;
            }
        }

        if (received_new_header) {
            LogInfoEvent(
                BCLog::ALL, "relay_compact_header_seen",
                "Saw new cmpctblock header hash={block_hash} peer={peer_id}")
                .Field(BCLog::LogField::BlockHash, blockhash)
                .Field(BCLog::LogField::PeerId, pfrom.GetId());
        }

        // When we succeed in decoding a block's txids from a cmpctblock
        // message we typically jump to the BLOCKTXN handling code, with a
        // dummy (empty) BLOCKTXN message, to re-use the logic there in
        // completing processing of the putative block (without cs_main).
        bool fProcessBLOCKTXN = false;
        DataStream blockTxnMsg{};

        // If we end up treating this as a plain headers message, call that as
        // well
        // without cs_main.
        bool fRevertToHeaderProcessing = false;

        // Keep a CBlock for "optimistic" compactblock reconstructions (see
        // below)
        std::shared_ptr<CBlock> pblock = std::make_shared<CBlock>();
        bool fBlockReconstructed = false;

        {
            LOCK(cs_main);

            // If AcceptBlockHeader returned true, it set pindex
            if (!pindex) {
                LogErrorEvent(
                    BCLog::ALL, "relay_compact_header_index_missing",
                    "cmpctblock: header accepted but no pindex for block "
                    "{block_hash}")
                    .Field(BCLog::LogField::BlockHash, blockhash);
                // Nothing to do here
                return;
            }

            UpdateBlockAvailability(pfrom.GetId(), pindex->GetBlockHash());

            CNodeState *nodestate = State(pfrom.GetId());

            // If this was a new header with more work than our tip, update the
            // peer's last block announcement time
            if (received_new_header &&
                pindex->nChainWork >
                    m_chainman.ActiveChain().Tip()->nChainWork) {
                nodestate->m_last_block_announcement = GetTime();
            }

            if (pindex->nStatus.hasData()) {
                // Nothing to do here
                return;
            }

            auto range_flight =
                mapBlocksInFlight.equal_range(pindex->GetBlockHash());
            size_t already_in_flight =
                std::distance(range_flight.first, range_flight.second);
            bool requested_block_from_this_peer{false};

            // Multimap ensures ordering of outstanding requests. It's either
            // empty or first in line.
            bool first_in_flight =
                already_in_flight == 0 ||
                (range_flight.first->second.first == pfrom.GetId());

            while (range_flight.first != range_flight.second) {
                if (range_flight.first->second.first == pfrom.GetId()) {
                    requested_block_from_this_peer = true;
                    break;
                }
                range_flight.first++;
            }

            if (pindex->nChainWork <=
                    m_chainman.ActiveChain()
                        .Tip()
                        ->nChainWork || // We know something better
                pindex->nTx != 0) {
                // We had this block at some point, but pruned it
                if (requested_block_from_this_peer) {
                    // We requested this block for some reason, but our mempool
                    // will probably be useless so we just grab the block via
                    // normal getdata.
                    std::vector<CInv> vInv(1);
                    vInv[0] = CInv(MSG_BLOCK, blockhash);
                    MakeAndPushMessage(pfrom, NetMsgType::GETDATA, vInv);
                }
                return;
            }

            // If we're not close to tip yet, give up and let parallel block
            // fetch work its magic.
            if (!already_in_flight && !CanDirectFetch()) {
                return;
            }

            // We want to be a bit conservative just to be extra careful about
            // DoS possibilities in compact block processing...
            if (pindex->nHeight <= m_chainman.ActiveChain().Height() + 2) {
                if ((already_in_flight < MAX_CMPCTBLOCKS_INFLIGHT_PER_BLOCK &&
                     nodestate->vBlocksInFlight.size() <
                         MAX_BLOCKS_IN_TRANSIT_PER_PEER) ||
                    requested_block_from_this_peer) {
                    std::list<QueuedBlock>::iterator *queuedBlockIt = nullptr;
                    if (!BlockRequested(config, pfrom.GetId(), *pindex,
                                        &queuedBlockIt)) {
                        if (!(*queuedBlockIt)->partialBlock) {
                            (*queuedBlockIt)
                                ->partialBlock.reset(
                                    new PartiallyDownloadedBlock(config,
                                                                 &m_mempool));
                        } else {
                            // The block was already in flight using compact
                            // blocks from the same peer.
                            LogDebug(BCLog::NET, "Peer sent us compact block "
                                                 "we were already syncing!\n");
                            return;
                        }
                    }

                    PartiallyDownloadedBlock &partialBlock =
                        *(*queuedBlockIt)->partialBlock;
                    ReadStatus status =
                        partialBlock.InitData(cmpctblock, vExtraTxnForCompact);
                    if (status == READ_STATUS_INVALID) {
                        // Reset in-flight state in case Misbehaving does not
                        // result in a disconnect
                        RemoveBlockRequest(pindex->GetBlockHash(),
                                           pfrom.GetId());
                        Misbehaving(*peer, "invalid compact block");
                        return;
                    } else if (status == READ_STATUS_FAILED) {
                        if (first_in_flight) {
                            // Duplicate txindices, the block is now in-flight,
                            // so just request it.
                            std::vector<CInv> vInv(1);
                            vInv[0] = CInv(MSG_BLOCK, blockhash);
                            MakeAndPushMessage(pfrom, NetMsgType::GETDATA,
                                               vInv);
                        } else {
                            // Give up for this peer and wait for other peer(s)
                            RemoveBlockRequest(pindex->GetBlockHash(),
                                               pfrom.GetId());
                        }
                        return;
                    }

                    BlockTransactionsRequest req;
                    for (size_t i = 0; i < cmpctblock.BlockTxCount(); i++) {
                        if (!partialBlock.IsTxAvailable(i)) {
                            req.indices.push_back(i);
                        }
                    }
                    if (req.indices.empty()) {
                        // Dirty hack to jump to BLOCKTXN code (TODO: move
                        // message handling into their own functions)
                        BlockTransactions txn;
                        txn.blockhash = blockhash;
                        blockTxnMsg << txn;
                        fProcessBLOCKTXN = true;
                    } else if (first_in_flight) {
                        // We will try to round-trip any compact blocks we get
                        // on failure, as long as it's first...
                        req.blockhash = pindex->GetBlockHash();
                        MakeAndPushMessage(pfrom, NetMsgType::GETBLOCKTXN, req);
                    } else if (pfrom.m_bip152_highbandwidth_to &&
                               (!pfrom.IsInboundConn() ||
                                IsBlockRequestedFromOutbound(blockhash) ||
                                already_in_flight <
                                    MAX_CMPCTBLOCKS_INFLIGHT_PER_BLOCK - 1)) {
                        // ... or it's a hb relay peer and:
                        // - peer is outbound, or
                        // - we already have an outbound attempt in flight (so
                        // we'll take what we can get), or
                        // - it's not the final parallel download slot (which we
                        // may reserve for first outbound)
                        req.blockhash = pindex->GetBlockHash();
                        MakeAndPushMessage(pfrom, NetMsgType::GETBLOCKTXN, req);
                    } else {
                        // Give up for this peer and wait for other peer(s)
                        RemoveBlockRequest(pindex->GetBlockHash(),
                                           pfrom.GetId());
                    }
                } else {
                    // This block is either already in flight from a different
                    // peer, or this peer has too many blocks outstanding to
                    // download from. Optimistically try to reconstruct anyway
                    // since we might be able to without any round trips.
                    PartiallyDownloadedBlock tempBlock(config, &m_mempool);
                    ReadStatus status =
                        tempBlock.InitData(cmpctblock, vExtraTxnForCompact);
                    if (status != READ_STATUS_OK) {
                        // TODO: don't ignore failures
                        return;
                    }
                    std::vector<CTransactionRef> dummy;
                    status = tempBlock.FillBlock(*pblock, dummy);
                    if (status == READ_STATUS_OK) {
                        fBlockReconstructed = true;
                    }
                }
            } else {
                if (requested_block_from_this_peer) {
                    // We requested this block, but its far into the future, so
                    // our mempool will probably be useless - request the block
                    // normally.
                    std::vector<CInv> vInv(1);
                    vInv[0] = CInv(MSG_BLOCK, blockhash);
                    MakeAndPushMessage(pfrom, NetMsgType::GETDATA, vInv);
                    return;
                } else {
                    // If this was an announce-cmpctblock, we want the same
                    // treatment as a header message.
                    fRevertToHeaderProcessing = true;
                }
            }
        } // cs_main

        if (fProcessBLOCKTXN) {
            return ProcessMessage(config, pfrom, NetMsgType::BLOCKTXN,
                                  blockTxnMsg, time_received, interruptMsgProc);
        }

        if (fRevertToHeaderProcessing) {
            // Headers received from HB compact block peers are permitted to be
            // relayed before full validation (see BIP 152), so we don't want to
            // disconnect the peer if the header turns out to be for an invalid
            // block. Note that if a peer tries to build on an invalid chain,
            // that will be detected and the peer will be banned.
            return ProcessHeadersMessage(config, pfrom, *peer,
                                         {cmpctblock.header},
                                         /*via_compact_block=*/true);
        }

        if (fBlockReconstructed) {
            // If we got here, we were able to optimistically reconstruct a
            // block that is in flight from some other peer.
            {
                LOCK(cs_main);
                mapBlockSource.emplace(pblock->GetHash(),
                                       std::make_pair(pfrom.GetId(), false));
                m_chainman.PrefetchBlockCoinsLocked(pblock);
            }
            // Setting force_processing to true means that we bypass some of
            // our anti-DoS protections in AcceptBlock, which filters
            // unrequested blocks that might be trying to waste our resources
            // (eg disk space). Because we only try to reconstruct blocks when
            // we're close to caught up (via the CanDirectFetch() requirement
            // above, combined with the behavior of not requesting blocks until
            // we have a chain with at least the minimum chain work), and we
            // ignore compact blocks with less work than our tip, it is safe to
            // treat reconstructed compact blocks as having been requested.
            ProcessBlock(config, pfrom, pblock, /*force_processing=*/true,
                         /*min_pow_checked=*/true);
            // hold cs_main for CBlockIndex::IsValid()
            LOCK(cs_main);
            if (pindex->IsValid(BlockValidity::TRANSACTIONS)) {
                // Clear download state for this block, which is in process from
                // some other peer. We do this after calling. ProcessNewBlock so
                // that a malleated cmpctblock announcement can't be used to
                // interfere with block relay.
                RemoveBlockRequest(pblock->GetHash(), std::nullopt);
            }
        }
        return;
    }

    if (msg_type == NetMsgType::BLOCKTXN) {
        // Ignore blocktxn received while importing
        if (m_chainman.m_blockman.LoadingBlocks()) {
            LogDebug(BCLog::NET,
                     "Unexpected blocktxn message received from peer %d\n",
                     pfrom.GetId());
            return;
        }

        BlockTransactions resp;
        vRecv >> resp;

        std::shared_ptr<CBlock> pblock = std::make_shared<CBlock>();
        bool fBlockRead = false;
        {
            LOCK(cs_main);

            auto range_flight = mapBlocksInFlight.equal_range(resp.blockhash);
            size_t already_in_flight =
                std::distance(range_flight.first, range_flight.second);
            bool requested_block_from_this_peer{false};

            // Multimap ensures ordering of outstanding requests. It's either
            // empty or first in line.
            bool first_in_flight =
                already_in_flight == 0 ||
                (range_flight.first->second.first == pfrom.GetId());

            while (range_flight.first != range_flight.second) {
                auto [node_id, block_it] = range_flight.first->second;
                if (node_id == pfrom.GetId() && block_it->partialBlock) {
                    requested_block_from_this_peer = true;
                    break;
                }
                range_flight.first++;
            }

            if (!requested_block_from_this_peer) {
                LogDebug(BCLog::NET,
                         "Peer %d sent us block transactions for block "
                         "we weren't expecting\n",
                         pfrom.GetId());
                return;
            }

            PartiallyDownloadedBlock &partialBlock =
                *range_flight.first->second.second->partialBlock;
            ReadStatus status = partialBlock.FillBlock(*pblock, resp.txn);
            if (status == READ_STATUS_INVALID) {
                // Reset in-flight state in case of Misbehaving does not
                // result in a disconnect.
                RemoveBlockRequest(resp.blockhash, pfrom.GetId());
                Misbehaving(
                    *peer,
                    "invalid compact block/non-matching block transactions");
                return;
            } else if (status == READ_STATUS_FAILED) {
                if (first_in_flight) {
                    // Might have collided, fall back to getdata now :(
                    std::vector<CInv> invs;
                    invs.push_back(CInv(MSG_BLOCK, resp.blockhash));
                    MakeAndPushMessage(pfrom, NetMsgType::GETDATA, invs);
                } else {
                    RemoveBlockRequest(resp.blockhash, pfrom.GetId());
                    LogDebug(
                        BCLog::NET,
                        "Peer %d sent us a compact block but it failed to "
                        "reconstruct, waiting on first download to complete\n",
                        pfrom.GetId());
                    return;
                }
            } else {
                // Block is either okay, or possibly we received
                // READ_STATUS_CHECKBLOCK_FAILED.
                // Note that CheckBlock can only fail for one of a few reasons:
                // 1. bad-proof-of-work (impossible here, because we've already
                //    accepted the header)
                // 2. merkleroot doesn't match the transactions given (already
                //    caught in FillBlock with READ_STATUS_FAILED, so
                //    impossible here)
                // 3. the block is otherwise invalid (eg invalid coinbase,
                //    block is too big, too many sigChecks, etc).
                // So if CheckBlock failed, #3 is the only possibility.
                // Under BIP 152, we don't DoS-ban unless proof of work is
                // invalid (we don't require all the stateless checks to have
                // been run). This is handled below, so just treat this as
                // though the block was successfully read, and rely on the
                // handling in ProcessNewBlock to ensure the block index is
                // updated, etc.

                // it is now an empty pointer
                RemoveBlockRequest(resp.blockhash, pfrom.GetId());
                fBlockRead = true;
                // We requested it: start reading the coins it spends.
                m_chainman.PrefetchBlockCoinsLocked(pblock);
                // mapBlockSource is used for potentially punishing peers and
                // updating which peers send us compact blocks, so the race
                // between here and cs_main in ProcessNewBlock is fine.
                // BIP 152 permits peers to relay compact blocks after
                // validating the header only; we should not punish peers
                // if the block turns out to be invalid.
                mapBlockSource.emplace(resp.blockhash,
                                       std::make_pair(pfrom.GetId(), false));
            }
        } // Don't hold cs_main when we call into ProcessNewBlock
        if (fBlockRead) {
            // Since we requested this block (it was in mapBlocksInFlight),
            // force it to be processed, even if it would not be a candidate for
            // new tip (missing previous block, chain not long enough, etc)
            // This bypasses some anti-DoS logic in AcceptBlock (eg to prevent
            // disk-space attacks), but this should be safe due to the
            // protections in the compact block handler -- see related comment
            // in compact block optimistic reconstruction handling.
            ProcessBlock(config, pfrom, pblock, /*force_processing=*/true,
                         /*min_pow_checked=*/true);
        }
        return;
    }

    if (msg_type == NetMsgType::HEADERS) {
        // Ignore headers received while importing
        if (m_chainman.m_blockman.LoadingBlocks()) {
            LogDebug(BCLog::NET,
                     "Unexpected headers message received from peer %d\n",
                     pfrom.GetId());
            return;
        }

        std::vector<CBlockHeader> headers;

        // Bypass the normal CBlock deserialization, as we don't want to risk
        // deserializing 2000 full blocks.
        unsigned int nCount = ReadCompactSize(vRecv);
        if (nCount > MAX_HEADERS_RESULTS) {
            Misbehaving(*peer,
                        strprintf("too-many-headers: headers message size = %u",
                                  nCount));
            return;
        }
        headers.resize(nCount);
        for (unsigned int n = 0; n < nCount; n++) {
            vRecv >> headers[n];
            // Note: Lotus headers don't have a superfluous tx count at the end
        }

        ProcessHeadersMessage(config, pfrom, *peer, std::move(headers),
                              /*via_compact_block=*/false);

        // Check if the headers presync progress needs to be reported to
        // validation. This needs to be done without holding the
        // m_headers_presync_mutex lock.
        if (m_headers_presync_should_signal.exchange(false)) {
            HeadersPresyncStats stats;
            {
                LOCK(m_headers_presync_mutex);
                auto it =
                    m_headers_presync_stats.find(m_headers_presync_bestpeer);
                if (it != m_headers_presync_stats.end()) {
                    stats = it->second;
                }
            }
            if (stats.second) {
                m_chainman.ReportHeadersPresync(
                    stats.first, stats.second->first, stats.second->second);
            }
        }

        return;
    }

    if (msg_type == NetMsgType::BLOCK) {
        // Ignore block received while importing
        if (m_chainman.m_blockman.LoadingBlocks()) {
            LogDebug(BCLog::NET,
                     "Unexpected block message received from peer %d\n",
                     pfrom.GetId());
            return;
        }

        std::shared_ptr<CBlock> pblock = std::make_shared<CBlock>();
        vRecv >> *pblock;

        LogEvent(BCLog::NET, "peer_block_received",
                 "received block {block_hash} peer={peer_id}")
            .Field(BCLog::LogField::BlockHash, pblock->GetHash())
            .Field(BCLog::LogField::PeerId, pfrom.GetId());

        const CBlockIndex *prev_block{nullptr};
        {
            LOCK(m_chainman.GetMutex());
            prev_block =
                m_chainman.m_blockman.LookupBlockIndex(pblock->hashPrevBlock);
            // Start reading the coins it spends now, so the disk reads overlap
            // with the Merkle check, CheckBlock and storing the block. Only
            // for blocks we asked for or whose header claims enough work
            // (PrefetchBlockCoinsLocked also checks its proof of work).
            if (IsBlockRequested(pblock->GetHash()) ||
                (prev_block &&
                 prev_block->nChainWork + CalculateClaimedHeadersWork(
                                              {pblock->GetBlockHeader()}) >=
                     GetAntiDoSWorkThreshold())) {
                m_chainman.PrefetchBlockCoinsLocked(pblock);
            }
        }

        if (IsBlockMutated(/*block=*/*pblock)) {
            LogPrintLevel(BCLog::NET, BCLog::Level::Debug,
                          "Received mutated block from peer=%d\n", peer->m_id);
            Misbehaving(*peer, "mutated block");
            WITH_LOCK(cs_main,
                      RemoveBlockRequest(pblock->GetHash(), peer->m_id));
            return;
        }

        // Process all blocks from whitelisted peers, even if not requested,
        // unless we're still syncing with the network. Such an unrequested
        // block may still be processed, subject to the conditions in
        // AcceptBlock().
        bool forceProcessing = pfrom.HasPermission(NetPermissionFlags::NoBan) &&
                               !m_chainman.IsInitialBlockDownload();
        const BlockHash hash = pblock->GetHash();
        bool min_pow_checked = false;
        {
            LOCK(cs_main);
            // Always process the block if we requested it, since we may
            // need it even when it's not a candidate for a new best tip.
            forceProcessing = IsBlockRequested(hash);
            RemoveBlockRequest(hash, pfrom.GetId());
            // mapBlockSource is only used for punishing peers and setting
            // which peers send us compact blocks, so the race between here and
            // cs_main in ProcessNewBlock is fine.
            mapBlockSource.emplace(hash, std::make_pair(pfrom.GetId(), true));

            // Check claimed work on this block against our anti-dos thresholds.
            if (prev_block &&
                prev_block->nChainWork + CalculateClaimedHeadersWork(
                                             {pblock->GetBlockHeader()}) >=
                    GetAntiDoSWorkThreshold()) {
                min_pow_checked = true;
            }
        }
        ProcessBlock(config, pfrom, pblock, forceProcessing, min_pow_checked);
        return;
    }

    if (msg_type == NetMsgType::AVAHELLO) {
        if (!m_avalanche) {
            return;
        }
        {
            LOCK(pfrom.cs_avalanche_pubkey);
            if (pfrom.m_avalanche_pubkey.has_value()) {
                LogDebug(
                    BCLog::AVALANCHE,
                    "Ignoring avahello from peer %d: already in our node set\n",
                    pfrom.GetId());
                return;
            }

            avalanche::Delegation delegation;
            vRecv >> delegation;

            // A delegation with an all zero limited id indicates that the peer
            // has no proof, so we're done.
            if (delegation.getLimitedProofId() != uint256::ZERO) {
                avalanche::DelegationState state;
                CPubKey pubkey;
                if (!delegation.verify(state, pubkey)) {
                    Misbehaving(*peer, "invalid-delegation");
                    return;
                }
                pfrom.m_avalanche_pubkey = std::move(pubkey);

                HashWriter sighasher{};
                sighasher << delegation.getId();
                sighasher << pfrom.nRemoteHostNonce;
                sighasher << pfrom.GetLocalNonce();
                sighasher << pfrom.nRemoteExtraEntropy;
                sighasher << pfrom.GetLocalExtraEntropy();

                SchnorrSig sig;
                vRecv >> sig;
                if (!(*pfrom.m_avalanche_pubkey)
                         .VerifySchnorr(sighasher.GetHash(), sig)) {
                    Misbehaving(*peer, "invalid-avahello-signature");
                    return;
                }

                // If we don't know this proof already, add it to the tracker so
                // it can be requested.
                const avalanche::ProofId proofid(delegation.getProofId());
                if (!AlreadyHaveProof(proofid)) {
                    const bool preferred = isPreferredDownloadPeer(pfrom);
                    LOCK(cs_proofrequest);
                    AddProofAnnouncement(pfrom, proofid,
                                         GetTime<std::chrono::microseconds>(),
                                         preferred);
                }

                uint32_t max_elements{AVALANCHE_MAX_ELEMENT_POLL_LEGACY};
                if (pfrom.GetCommonVersion() >=
                        AVALANCHE_MAX_ELEMENT_BUMP_VERSION &&
                    !vRecv.empty()) {
                    vRecv >> max_elements;
                    // max_elements below AVALANCHE_MAX_ELEMENT_POLL_LEGACY is
                    // invalid
                    if (max_elements < AVALANCHE_MAX_ELEMENT_POLL_LEGACY) {
                        Misbehaving(*peer, "avahello-max-elements-too-low");
                        return;
                    }
                }

                max_elements = std::min(
                    max_elements, uint32_t(m_avalanche->getMaxElementPoll()));

                // Don't check the return value. If it fails we probably don't
                // know about the proof yet.
                m_avalanche->withPeerManager([&](avalanche::PeerManager &pm) {
                    return pm.addNode(pfrom.GetId(), proofid, max_elements);
                });
            }

            pfrom.m_avalanche_enabled = true;
        }

        // Send getavaaddr and getavaproofs to our avalanche outbound or
        // manual connections
        if (!pfrom.IsInboundConn()) {
            MakeAndPushMessage(pfrom, NetMsgType::GETAVAADDR);
            WITH_LOCK(peer->m_addr_token_bucket_mutex,
                      peer->m_addr_token_bucket += m_opts.max_addr_to_send);

            if (peer->m_proof_relay && !m_chainman.IsInitialBlockDownload()) {
                MakeAndPushMessage(pfrom, NetMsgType::GETAVAPROOFS);
                peer->m_proof_relay->compactproofs_requested = true;
            }
        }

        return;
    }

    if (msg_type == NetMsgType::AVAPOLL) {
        if (!m_avalanche) {
            return;
        }
        const auto now = Now<SteadyMilliseconds>();

        const auto last_poll = pfrom.m_last_poll;
        pfrom.m_last_poll = now;

        if (now <
            last_poll + std::chrono::milliseconds(m_opts.avalanche_cooldown)) {
            LogDebug(BCLog::AVALANCHE,
                     "Ignoring repeated avapoll from peer %d: cooldown not "
                     "elapsed\n",
                     pfrom.GetId());
            if (auto *metrics{node::GetNodeMetrics()}) {
                metrics->avalanche_polls_received.Add(/*ignored=*/1);
            }
            return;
        }

        const bool quorum_established = m_avalanche->isQuorumEstablished();

        uint64_t round;
        Unserialize(vRecv, round);

        unsigned int nCount = ReadCompactSize(vRecv);
        if (nCount > m_avalanche->getMaxElementPoll()) {
            Misbehaving(
                *peer,
                strprintf("too-many-ava-poll: poll message size = %u", nCount));
            return;
        }

        std::vector<avalanche::Vote> votes;
        votes.reserve(nCount);

        bool fPreconsensus{false};
        bool fStakingPreconsensus{false};
        {
            LOCK(::cs_main);
            const CBlockIndex *tip = m_chainman.ActiveTip();
            fPreconsensus = m_avalanche->isPreconsensusActivated(tip);
            fStakingPreconsensus =
                m_avalanche->isStakingPreconsensusActivated(tip);
        }

        for (unsigned int n = 0; n < nCount; n++) {
            CInv inv;
            vRecv >> inv;

            // Default vote for unknown inv type
            uint32_t vote = -1;

            // We don't vote definitively until we have an established quorum
            if (!quorum_established) {
                votes.emplace_back(vote, inv.hash);
                continue;
            }

            // If inv's type is known, get a vote for its hash
            switch (inv.type) {
                case MSG_TX: {
                    if (fPreconsensus) {
                        vote =
                            GetAvalancheVoteForTx(*m_avalanche, TxId(inv.hash));
                    }
                } break;
                case MSG_BLOCK: {
                    vote = WITH_LOCK(cs_main, return GetAvalancheVoteForBlock(
                                                  BlockHash(inv.hash)));
                } break;
                case MSG_AVA_PROOF: {
                    vote = getAvalancheVoteForProof(
                        *m_avalanche, avalanche::ProofId(inv.hash));
                } break;
                case MSG_AVA_STAKE_CONTENDER: {
                    if (fStakingPreconsensus) {
                        vote = m_avalanche->getStakeContenderStatus(
                            avalanche::StakeContenderId(inv.hash));
                    }
                } break;
                case MSG_AVA_TREASURY_CONTENDER: {
                    vote = m_avalanche->getTreasuryContenderStatus(
                        avalanche::TreasuryContenderId(inv.hash));
                } break;
                case MSG_AVA_MEMPOOL_BATCH: {
                    if (m_avalanche->isMempoolBatchKnown(inv.hash)) {
                        vote = m_avalanche->isMempoolBatchLocallyAccepted(
                                   inv.hash)
                                   ? 0
                                   : 1;
                    }
                } break;
                default: {
                    LogDebug(BCLog::AVALANCHE,
                             "poll inv type %d unknown from peer=%d\n",
                             inv.type, pfrom.GetId());
                }
            }

            votes.emplace_back(vote, inv.hash);
        }

        if (auto *metrics{node::GetNodeMetrics()}) {
            metrics->avalanche_polls_received.Add(/*answered=*/0);
        }
        // Send the query to the node.
        m_avalanche->sendResponse(
            &pfrom, avalanche::Response(round, m_opts.avalanche_cooldown,
                                        std::move(votes)));
        return;
    }

    if (msg_type == NetMsgType::AVARESPONSE) {
        if (!m_avalanche) {
            return;
        }
        avalanche::Response response;
        if (m_preverified_ava_response.has_value()) {
            response = std::move(*m_preverified_ava_response);
            m_preverified_ava_response.reset();
        } else {
            // As long as QUIC is not implemented, we need to sign response and
            // verify response's signatures in order to avoid any manipulation
            // of messages at the transport level.
            HashVerifier verifier(vRecv);
            verifier >> response;

            SchnorrSig sig;
            vRecv >> sig;

            {
                LOCK(pfrom.cs_avalanche_pubkey);
                auto preverified = m_preverified_ava_signatures.extract(pfrom.GetId());
                const bool preverified_match = !preverified.empty() &&
                    pfrom.m_avalanche_pubkey &&
                    preverified.mapped().pubkey == *pfrom.m_avalanche_pubkey &&
                    preverified.mapped().hash == verifier.GetHash() &&
                    preverified.mapped().signature == sig;
                if (!pfrom.m_avalanche_pubkey.has_value() ||
                    (!preverified_match && !(*pfrom.m_avalanche_pubkey)
                         .VerifySchnorr(verifier.GetHash(), sig))) {
                    Misbehaving(*peer, "invalid-ava-response-signature");
                    return;
                }
            }
        }

        auto now = GetTime<std::chrono::seconds>();

        std::vector<avalanche::VoteItemUpdate> updates;
        bool disconnect{false};
        std::string error;
        if (!m_avalanche->registerVotes(pfrom.GetId(), response, updates,
                                        disconnect, error)) {
            if (disconnect) {
                Misbehaving(*peer, error);
                return;
            }

            // Otherwise the node may have got a network issue. Increase the
            // fault counter instead and only ban if we reached a threshold.
            // This allows for fault tolerance should there be a temporary
            // outage while still preventing DoS'ing behaviors, as the counter
            // is reset if no fault occured over some time period.
            pfrom.m_avalanche_message_fault_counter++;
            pfrom.m_avalanche_last_message_fault = now;

            // Allow up to 12 messages before increasing the ban score. Since
            // the queries are cleared after 10s, this is at least 2 minutes
            // of network outage tolerance over the 1h window.
            if (pfrom.m_avalanche_message_fault_counter > 12) {
                LogDebug(
                    BCLog::AVALANCHE,
                    "Repeated failure to register votes from peer %d: %s\n",
                    pfrom.GetId(), error);
                pfrom.m_avalanche_message_fault_score += 2;
                if (pfrom.m_avalanche_message_fault_score > 100) {
                    Misbehaving(*peer, error);
                }
                return;
            }
        }

        // If no fault occurred within the last hour, reset the fault counter
        if (now > (pfrom.m_avalanche_last_message_fault.load() + 1h)) {
            pfrom.m_avalanche_message_fault_counter = 0;
        }

        pfrom.invsVoted(response.GetVotes().size());

        auto logVoteUpdate = [](const auto &voteUpdate,
                                const std::string &voteItemTypeStr,
                                const auto &voteItemId) {
            std::string voteOutcome;
            bool alwaysPrint = false;
            switch (voteUpdate.getStatus()) {
                case avalanche::VoteStatus::Invalid:
                    voteOutcome = "invalidated";
                    alwaysPrint = true;
                    break;
                case avalanche::VoteStatus::Rejected:
                    voteOutcome = "rejected";
                    break;
                case avalanche::VoteStatus::Accepted:
                    voteOutcome = "accepted";
                    break;
                case avalanche::VoteStatus::Finalized:
                    voteOutcome = "finalized";
                    // Don't log tx finalization unconditionally as it can be
                    // quite spammy.
                    alwaysPrint = voteItemTypeStr != "tx";
                    break;
                case avalanche::VoteStatus::Stale:
                    voteOutcome = "stalled";
                    alwaysPrint = true;
                    break;

                    // No default case, so the compiler can warn about missing
                    // cases
            }

            // Always log the stake contenders to the avalanche category
            alwaysPrint &= (voteItemTypeStr != "contender");

            if (alwaysPrint) {
                LogInfoEvent(
                    BCLog::ALL, "avalanche_vote_updated",
                    "Avalanche {vote_outcome} {vote_item_type} {vote_item_id}")
                    .Field(BCLog::LogField::VoteOutcome, voteOutcome)
                    .Field(BCLog::LogField::VoteItemType, voteItemTypeStr)
                    .Field(BCLog::LogField::VoteItemId, voteItemId);
            } else {
                // Only print these messages if -debug=avalanche is set
                LogEvent(
                    BCLog::AVALANCHE, "avalanche_vote_updated",
                    "Avalanche {vote_outcome} {vote_item_type} {vote_item_id}")
                    .Field(BCLog::LogField::VoteOutcome, voteOutcome)
                    .Field(BCLog::LogField::VoteItemType, voteItemTypeStr)
                    .Field(BCLog::LogField::VoteItemId, voteItemId);
            }
        };

        bool shouldActivateBestChain = false;

        bool fPreconsensus{false};
        bool fStakingPreconsensus{false};
        {
            LOCK(::cs_main);
            const CBlockIndex *tip = m_chainman.ActiveTip();
            fPreconsensus = m_avalanche->isPreconsensusActivated(tip);
            fStakingPreconsensus =
                m_avalanche->isStakingPreconsensusActivated(tip);
        }

        for (const auto &u : updates) {
            const avalanche::AnyVoteItem &item = u.getVoteItem();

            // Don't use a visitor here as we want to ignore unsupported item
            // types. This comes in handy when adding new types.
            if (auto pitem = std::get_if<const avalanche::ProofRef>(&item)) {
                avalanche::ProofRef proof = *pitem;
                const avalanche::ProofId &proofid = proof->getId();

                logVoteUpdate(u, "proof", proofid);

                auto rejectionMode =
                    avalanche::PeerManager::RejectionMode::DEFAULT;
                auto nextCooldownTimePoint = GetTime<std::chrono::seconds>();
                switch (u.getStatus()) {
                    case avalanche::VoteStatus::Invalid:
                        m_avalanche->withPeerManager(
                            [&](avalanche::PeerManager &pm) {
                                pm.setInvalid(proofid);
                            });
                        // Fallthrough
                    case avalanche::VoteStatus::Stale:
                        // Invalidate mode removes the proof from all proof
                        // pools
                        rejectionMode =
                            avalanche::PeerManager::RejectionMode::INVALIDATE;
                        // Fallthrough
                    case avalanche::VoteStatus::Rejected:
                        if (!m_avalanche->withPeerManager(
                                [&](avalanche::PeerManager &pm) {
                                    return pm.rejectProof(proofid,
                                                          rejectionMode);
                                })) {
                            LogDebug(BCLog::AVALANCHE,
                                     "ERROR: Failed to reject proof: %s\n",
                                     proofid.GetHex());
                        }
                        break;
                    case avalanche::VoteStatus::Finalized:
                        m_avalanche->setRecentlyFinalized(proofid);
                        nextCooldownTimePoint += std::chrono::seconds(
                            m_opts.avalanche_peer_replacement_cooldown);
                    case avalanche::VoteStatus::Accepted:
                        if (!m_avalanche->withPeerManager(
                                [&](avalanche::PeerManager &pm) {
                                    pm.registerProof(
                                        proof,
                                        avalanche::PeerManager::
                                            RegistrationMode::FORCE_ACCEPT);
                                    return pm.forPeer(
                                        proofid,
                                        [&](const avalanche::Peer &peer) {
                                            pm.updateNextPossibleConflictTime(
                                                peer.peerid,
                                                nextCooldownTimePoint);
                                            if (u.getStatus() ==
                                                avalanche::VoteStatus::
                                                    Finalized) {
                                                pm.setFinalized(peer.peerid);
                                            }
                                            // Only fail if the peer was not
                                            // created
                                            return true;
                                        });
                                })) {
                            LogDebug(BCLog::AVALANCHE,
                                     "ERROR: Failed to accept proof: %s\n",
                                     proofid.GetHex());
                        }
                        break;
                }
            }

            auto getBlockFromIndex = [this](const CBlockIndex *pindex)
                -> std::shared_ptr<const CBlock> {
                // First check if the block is cached before reading
                // from disk.
                std::shared_ptr<const CBlock> pblock = WITH_LOCK(
                    m_most_recent_block_mutex, return m_most_recent_block);

                if (!pblock || pblock->GetHash() != pindex->GetBlockHash()) {
                    std::shared_ptr<CBlock> pblockRead =
                        std::make_shared<CBlock>();
                    if (!m_chainman.m_blockman.ReadBlock(*pblockRead,
                                                         *pindex)) {
                        LogErrorEvent(
                            BCLog::ALL, "relay_index_block_read_failed",
                            "getBlockFromIndex: cannot load block from disk "
                            "{block_hash}")
                            .Field(BCLog::LogField::BlockHash,
                                   pindex->GetBlockHash());
                        return nullptr;
                    }
                    pblock = pblockRead;
                }
                return pblock;
            };

            if (auto pitem = std::get_if<const CBlockIndex *>(&item)) {
                CBlockIndex *pindex = const_cast<CBlockIndex *>(*pitem);

                shouldActivateBestChain = true;

                logVoteUpdate(u, "block", pindex->GetBlockHash());

                switch (u.getStatus()) {
                    case avalanche::VoteStatus::Rejected: {
                        BlockValidationState state;
                        m_chainman.ActiveChainstate().ParkBlock(state, pindex);
                        if (!state.IsValid()) {
                            LogInfoEvent(
                                BCLog::ALL,
                                "avalanche_block_parking_database_failed",
                                "ERROR: Database error: {error}")
                                .Field(BCLog::LogField::Error,
                                       state.GetRejectReason());
                            return;
                        }
                    } break;
                    case avalanche::VoteStatus::Invalid: {
                        BlockValidationState state;
                        m_chainman.ActiveChainstate().ParkBlock(state, pindex);
                        if (!state.IsValid()) {
                            LogInfoEvent(
                                BCLog::ALL,
                                "avalanche_block_parking_database_failed",
                                "ERROR: Database error: {error}")
                                .Field(BCLog::LogField::Error,
                                       state.GetRejectReason());
                            return;
                        }

                        auto pblock = getBlockFromIndex(pindex);
                        if (!pblock) {
                            LogError("avaresponse: failed to get invalidated "
                                     "block from index\n");
                            break;
                        }
                        if (m_chainman.m_options.signals) {
                            LOCK(cs_main);
                            m_chainman.m_options.signals->BlockInvalidated(
                                pindex, pblock);
                        }
                    } break;
                    case avalanche::VoteStatus::Accepted: {
                        LOCK(cs_main);
                        m_chainman.ActiveChainstate().UnparkBlock(pindex);
                    } break;
                    case avalanche::VoteStatus::Finalized: {
                        m_avalanche->setRecentlyFinalized(
                            pindex->GetBlockHash());

                        m_avalanche->cleanupStakingRewards(pindex->nHeight);
                        m_avalanche->cleanupTreasuryContenders(pindex->nHeight);

                        std::unique_ptr<node::CBlockTemplate> blockTemplate;
                        {
                            LOCK(cs_main);
                            auto &chainstate = m_chainman.ActiveChainstate();
                            chainstate.UnparkBlock(pindex);

                            const bool newlyFinalized =
                                !chainstate.IsBlockAvalancheFinalized(pindex) &&
                                chainstate.AvalancheFinalizeBlock(pindex,
                                                                  *m_avalanche);

                            // Skip if the block is already finalized, aka an
                            // ancestor of the finalized tip.
                            if (fPreconsensus && newlyFinalized) {
                                // If the finalized block is not the tip, we
                                // need to keep track of the transactions from
                                // the non final blocks, so that we can check if
                                // they were finalized by pre-consensus.
                                // If these transactions were pruned from the
                                // radix tree, their finalization status could
                                // be lost in the case the non final blocks are
                                // later rejected.
                                CBlockIndex *tip = m_chainman.ActiveTip();
                                std::unordered_set<TxId, SaltedTxIdHasher>
                                    confirmedTxIdsInNonFinalizedBlocks;
                                bool missing_block = false;
                                for (const CBlockIndex *block = tip;
                                     block != nullptr && block != pindex;
                                     block = block->pprev) {
                                    auto currentBlock =
                                        getBlockFromIndex(block);
                                    if (!currentBlock) {
                                        LogErrorEvent(
                                            BCLog::ALL,
                                            "relay_finalized_descendant_"
                                            "missing",
                                            "avaresponse: failed to get "
                                            "finalized block descendant from "
                                            "index {block_hash}")
                                            .Field(BCLog::LogField::BlockHash,
                                                   block->GetBlockHash());
                                        missing_block = true;
                                        break;
                                    }
                                    for (const auto &tx : currentBlock->vtx) {
                                        confirmedTxIdsInNonFinalizedBlocks
                                            .insert(tx->GetId());
                                    }
                                }

                                if (missing_block) {
                                    // If any block data is missing, the cleanup
                                    // procedure will leave us in an
                                    // inconsistent state. Better skip the
                                    // procedure entirely.
                                    break;
                                }

                                // Remove the transactions that are not
                                // confirmed
                                LOCK(m_mempool.cs);
                                m_mempool.removeForFinalizedBlock(
                                    confirmedTxIdsInNonFinalizedBlocks);

                                // Now add mempool transactions to the poll.
                                // To determine which transaction to add, we
                                // leverage the legacy block template
                                // construction method and build a template with
                                // the most valuable txs in it. These
                                // transactions are sorted topologically;
                                // parents come before children, so we can poll
                                // for children first and optimize the number of
                                // polls.
                                node::BlockAssembler blockAssembler(
                                    config, chainstate, &m_mempool,
                                    m_avalanche);
                                blockAssembler.pblocktemplate.reset(
                                    new node::CBlockTemplate());

                                if (blockAssembler.pblocktemplate) {
                                    blockAssembler.addTxs(m_mempool);
                                    blockTemplate = std::move(
                                        blockAssembler.pblocktemplate);
                                }
                            }
                        } // release cs_main

                        if (blockTemplate) {
                            // We could check if the tx is final already but
                            // addToReconcile will skip the recently finalized
                            // txs, so let's abuse this feature and avoid a tree
                            // lookup for each tx as an optimization.
                            for (const auto &templateEntry :
                                 reverse_iterate(blockTemplate->entries)) {
                                m_avalanche->addToReconcile(templateEntry.tx);
                            }
                        }
                    } break;
                    case avalanche::VoteStatus::Stale:
                        // Fall back on Nakamoto consensus in the absence of
                        // Avalanche votes for other competing or descendant
                        // blocks.
                        break;
                }
            }

            if (fStakingPreconsensus) {
                if (auto pitem =
                        std::get_if<const avalanche::StakeContenderId>(&item)) {
                    const avalanche::StakeContenderId contenderId = *pitem;
                    logVoteUpdate(u, "contender", contenderId);

                    switch (u.getStatus()) {
                        case avalanche::VoteStatus::Rejected:
                        case avalanche::VoteStatus::Invalid: {
                            m_avalanche->rejectStakeContender(contenderId);
                            break;
                        }
                        case avalanche::VoteStatus::Finalized: {
                            m_avalanche->setRecentlyFinalized(contenderId);
                            m_avalanche->finalizeStakeContender(contenderId);
                            break;
                        }
                        case avalanche::VoteStatus::Accepted: {
                            m_avalanche->acceptStakeContender(contenderId);
                            break;
                        }
                        case avalanche::VoteStatus::Stale:
                            break;
                    }
                }
            }

            if (auto pitem =
                    std::get_if<const avalanche::TreasuryContenderId>(&item)) {
                const avalanche::TreasuryContenderId contenderId = *pitem;
                logVoteUpdate(u, "treasury_contender", contenderId);

                switch (u.getStatus()) {
                    case avalanche::VoteStatus::Rejected:
                    case avalanche::VoteStatus::Invalid: {
                        m_avalanche->rejectTreasuryContender(contenderId);
                        break;
                    }
                    case avalanche::VoteStatus::Finalized: {
                        m_avalanche->setRecentlyFinalized(contenderId);
                        m_avalanche->finalizeTreasuryContender(contenderId);
                        break;
                    }
                    case avalanche::VoteStatus::Accepted: {
                        m_avalanche->acceptTreasuryContender(contenderId);
                        break;
                    }
                    case avalanche::VoteStatus::Stale:
                        break;
                }
            }
            if (auto pitem =
                    std::get_if<const avalanche::MempoolBatchVoteItem>(&item)) {
                logVoteUpdate(u, "mempool_batch", pitem->GetId());
                if (u.getStatus() == avalanche::VoteStatus::Finalized) {
                    m_avalanche->setRecentlyFinalized(pitem->GetId());
                }
            }

            if (!fPreconsensus) {
                continue;
            }

            if (auto pitem = std::get_if<const CTransactionRef>(&item)) {
                const CTransactionRef tx = *pitem;
                assert(tx != nullptr);

                const TxId &txid = tx->GetId();
                const auto status{u.getStatus()};

                if (status != avalanche::VoteStatus::Finalized) {
                    // Because we also want to log the parents txs of this
                    // finalized tx, we log the finalization later.
                    logVoteUpdate(u, "tx", txid);
                }

                // Conflicting txs moved into the mempool below. Their orphan
                // children are reconsidered once the locks are released, as
                // for any transaction entering the mempool.
                std::vector<CTransactionRef> entered_mempool;

                switch (status) {
                    case avalanche::VoteStatus::Invalid: // Fallthrough
                    case avalanche::VoteStatus::Rejected: {
                        // Remove from the mempool and the finalized tree, as
                        // well as all the children txs. Note that removal from
                        // the finalized tree is only a safety net and should
                        // never happen.
                        LOCK2(cs_main, m_mempool.cs);

                        std::shared_ptr<const std::vector<Coin>> spentCoins;
                        if (status == avalanche::VoteStatus::Invalid) {
                            // Get the spent coins before removing the tx from
                            // the mempool.
                            CCoinsViewMemPool coinViewMempool(
                                &m_chainman.ActiveChainstate().CoinsTip(),
                                m_mempool);
                            CCoinsViewCache coinViewCache(&coinViewMempool);
                            auto _spentCoins = GetSpentCoins(tx, coinViewCache);
                            // spentCoins can be null here if the parent tx has
                            // been invalidated already
                            spentCoins =
                                _spentCoins.has_value()
                                    ? std::make_shared<const std::vector<Coin>>(
                                          std::move(*_spentCoins))
                                    : nullptr;
                        }

                        if (m_mempool.exists(txid)) {
                            m_mempool.removeRecursive(
                                *tx, MemPoolRemovalReason::AVALANCHE);

                            std::vector<CTransactionRef> conflictingTxs =
                                m_mempool.withConflicting(
                                    [&tx](const TxConflicting &conflicting) {
                                        return conflicting.GetConflictTxs(tx);
                                    });

                            if (conflictingTxs.size() > 0) {
                                // Pull the first tx only, erase the others so
                                // they can be re-downloaded if needed.
                                auto result = m_chainman.ProcessTransaction(
                                    conflictingTxs[0]);
                                if (result.m_state.IsValid()) {
                                    entered_mempool.push_back(
                                        conflictingTxs[0]);
                                } else {
                                    LogDebug(
                                        BCLog::AVALANCHE,
                                        "Attempting to pull a now invalid "
                                        "conflicting tx %s to mempool\n",
                                        conflictingTxs[0]->GetId().ToString());
                                }
                            }

                            m_mempool.withConflicting(
                                [&conflictingTxs,
                                 &tx](TxConflicting &conflicting) {
                                    for (const auto &conflictingTx :
                                         conflictingTxs) {
                                        conflicting.EraseTx(
                                            conflictingTx->GetId());
                                    }

                                    // Note that we don't store the descendants,
                                    // which should be re-downloaded. This could
                                    // be optimized but we will have to manage
                                    // the topological ordering.
                                    conflicting.AddTx(tx, NO_NODE);
                                });
                        }

                        if (status == avalanche::VoteStatus::Invalid) {
                            // Also remove from the conflicting pool. If it was
                            // in the mempool (unlikely) we just moved it there.
                            m_mempool.withConflicting(
                                [&txid](TxConflicting &conflicting) {
                                    conflicting.EraseTx(txid);
                                });

                            {
                                LOCK(m_recent_rejects_mutex);
                                m_recent_rejects.insert(txid);
                                m_has_recent_rejects.store(
                                    true, std::memory_order_relaxed);
                            }

                            AddToCompactExtraTransactions(tx);

                            if (m_mempool.m_opts.signals) {
                                m_mempool.m_opts.signals
                                    ->TransactionInvalidated(tx, spentCoins);
                            }
                        }

                        break;
                    }
                    case avalanche::VoteStatus::Finalized:
                        // fallthrough
                    case avalanche::VoteStatus::Accepted: {
                        {
                            LOCK2(cs_main, m_mempool.cs);
                            if (m_mempool.withConflicting(
                                    [&txid](const TxConflicting &conflicting) {
                                        return conflicting.HaveTx(txid);
                                    })) {
                                // Swap conflicting txs from/to the mempool
                                std::vector<CTransactionRef>
                                    mempool_conflicting_txs;
                                for (const auto &txin : tx->vin) {
                                    // Find the conflicting txs
                                    if (CTransactionRef conflict =
                                            m_mempool.GetConflictTx(
                                                txin.prevout)) {
                                        mempool_conflicting_txs.push_back(
                                            std::move(conflict));
                                    }
                                }
                                m_mempool.removeConflicts(*tx);

                                auto result = m_chainman.ProcessTransaction(tx);
                                if (!result.m_state.IsValid()) {
                                    LogError("accepted tx %s failed mempool "
                                             "acceptance: %s\n",
                                             txid.ToString(),
                                             result.m_state.ToString());
                                    break;
                                }
                                entered_mempool.push_back(tx);

                                m_mempool.withConflicting(
                                    [&txid, &mempool_conflicting_txs](
                                        TxConflicting &conflicting) {
                                        conflicting.EraseTx(txid);
                                        // Store the first tx only, the others
                                        // can be re-downloaded if needed.
                                        if (mempool_conflicting_txs.size() >
                                            0) {
                                            conflicting.AddTx(
                                                mempool_conflicting_txs[0],
                                                NO_NODE);
                                        }
                                    });
                            }
                        }

                        if (status == avalanche::VoteStatus::Finalized) {
                            LOCK2(cs_main, m_mempool.cs);
                            auto it = m_mempool.GetIter(txid);
                            if (!it.has_value()) {
                                LogDebug(
                                    BCLog::AVALANCHE,
                                    "Error: finalized tx (%s) is not in the "
                                    "mempool\n",
                                    txid.ToString());
                                break;
                            }

                            std::vector<TxId> finalizedTxIds;
                            m_mempool.setAvalancheFinalized(
                                **it, m_chainparams.GetConsensus(),
                                *Assert(m_chainman.ActiveTip()),
                                m_chainman.ActiveChainstate(), finalizedTxIds);

                            for (const auto &finalized_txid : finalizedTxIds) {
                                m_avalanche->setRecentlyFinalized(
                                    finalized_txid);
                                // Log the parent tx being implicitely finalized
                                // as well
                                logVoteUpdate(u, "tx", finalized_txid);
                            }

                            m_mempool.withConflicting(
                                [&](TxConflicting &conflicting)
                                    NO_THREAD_SAFETY_ANALYSIS {
                                        std::vector<CTransactionRef>
                                            conflictingTxs =
                                                conflicting.GetConflictTxs(tx);
                                        if (!conflictingTxs.empty()) {
                                            LOCK(m_recent_rejects_mutex);
                                            for (const auto &conflictingTx :
                                                 conflictingTxs) {
                                                m_recent_rejects.insert(
                                                    conflictingTx->GetId());
                                                conflicting.EraseTx(
                                                    conflictingTx->GetId());
                                            }
                                            m_has_recent_rejects.store(
                                                true,
                                                std::memory_order_relaxed);
                                        }
                                    });
                        }

                        break;
                    }
                    case avalanche::VoteStatus::Stale: {
                        LOCK(cs_main);

                        // If the tx is stale, there is no point keeping it
                        // around as it will no be mined. Let's remove it but
                        // also forget we got it so it can be eventually
                        // re-downloaded.
                        {
                            LOCK(m_mempool.cs);
                            m_mempool.removeRecursive(
                                *tx, MemPoolRemovalReason::AVALANCHE);

                            m_mempool.withConflicting(
                                [&txid](TxConflicting &conflicting) {
                                    conflicting.EraseTx(txid);
                                });
                        }

                        // Make sure we can request this tx again
                        WITH_LOCK(cs_txrequest, m_txrequest.ForgetInvId(txid));

                        {
                            // Save the stalled txids so that we can relay them
                            // to our peers.
                            LOCK(m_peer_mutex);
                            for (auto &it : m_peer_map) {
                                auto tx_relay = (*it.second).GetTxRelay();
                                if (!tx_relay) {
                                    continue;
                                }

                                LOCK(tx_relay->m_tx_inventory_mutex);

                                // We limit the size of the stalled txs set to
                                // avoid unbounded memory growth. In practice,
                                // this should not be an issue as stalled txs
                                // should be few and far between. If we are at
                                // the limit, remove the oldest entries.
                                auto &stalled_by_time =
                                    tx_relay->m_avalanche_stalled_txids
                                        .get<by_time>();
                                if (stalled_by_time.size() >=
                                    MAX_AVALANCHE_STALLED_TXIDS_PER_PEER) {
                                    stalled_by_time.erase(
                                        stalled_by_time.begin()->timeAdded);
                                }

                                tx_relay->m_avalanche_stalled_txids.insert(
                                    {txid, now});
                            }
                        }

                        AddToCompactExtraTransactions(tx);

                        break;
                    }
                }

                for (const CTransactionRef &entered : entered_mempool) {
                    ReconsiderOrphansSpending(*entered);
                }
            }
        }

        if (shouldActivateBestChain) {
            BlockValidationState state;
            if (!m_chainman.ActiveChainstate().ActivateBestChain(
                    state, /*pblock=*/nullptr, m_avalanche)) {
                LogInfoEvent(BCLog::ALL, "avalanche_chain_activation_failed",
                             "failed to activate chain ({error})")
                    .Field(BCLog::LogField::Error, state.ToString());
            }
        }

        return;
    }

    if (msg_type == NetMsgType::AVAPROOF) {
        if (!m_avalanche) {
            return;
        }
        auto proof = RCUPtr<avalanche::Proof>::make();
        vRecv >> *proof;

        ReceivedAvalancheProof(pfrom, *peer, proof);

        return;
    }

    if (msg_type == NetMsgType::AVABATCH) {
        if (!m_avalanche) {
            return;
        }
        avalanche::MempoolBatchAnnouncement announcement;
        vRecv >> announcement;
        if (announcement.tx_count == 0 || !announcement.IsValid()) {
            return;
        }
        const bool known_prev = WITH_LOCK(
            cs_main, return m_chainman.m_blockman.LookupBlockIndex(
                                announcement.prev_block_hash) != nullptr);
        if (!known_prev) {
            return;
        }
        bool locally_accepted = false;
        {
            LOCK(m_mempool.cs);
            const auto &spec =
                m_mempool.GetMerklixOverlay().GetSpeculativeOverlay();
            lotus::v2::Hash sub_a{};
            std::memcpy(sub_a.data(), announcement.subtree_a_root.begin(), 32);
            if (spec.GetTxCount() == announcement.tx_count &&
                spec.GetSubtreeARoot() == sub_a) {
                locally_accepted = true;
                std::vector<CTransactionRef> ordered_txs;
                ordered_txs.reserve(spec.GetTxCount());
                for (const auto &[_, oentry] : spec.GetOrderedTxs()) {
                    ordered_txs.push_back(
                        std::static_pointer_cast<const CTransaction>(
                            oentry.tx_ref));
                }
                m_v2_protocol_handler.RegisterCandidateOverlay(
                    announcement.prev_block_hash, std::move(ordered_txs));
            }
        }
        m_avalanche->registerMempoolBatch(announcement,
                                          /*locallyAccepted=*/locally_accepted);
        return;
    }

    if (msg_type == NetMsgType::GETAVAPROOFS) {
        if (!m_avalanche) {
            return;
        }
        if (peer->m_proof_relay == nullptr) {
            return;
        }

        auto now = GetTime<std::chrono::seconds>();
        if (now < peer->m_next_getavaproofs) {
            // Prevent a peer from exhausting our resources by spamming
            // getavaproofs messages.
            return;
        }

        // Only accept a getavaproofs every GETAVAPROOFS_INTERVAL at most
        peer->m_next_getavaproofs = now + GETAVAPROOFS_INTERVAL;

        peer->m_proof_relay->lastSharedProofsUpdate = now;

        peer->m_proof_relay->sharedProofs =
            m_avalanche->withPeerManager([&](const avalanche::PeerManager &pm) {
                return pm.getShareableProofsSnapshot();
            });

        avalanche::CompactProofs compactProofs(
            peer->m_proof_relay->sharedProofs);
        MakeAndPushMessage(pfrom, NetMsgType::AVAPROOFS, compactProofs);

        return;
    }

    if (msg_type == NetMsgType::AVAPROOFS) {
        if (!m_avalanche) {
            return;
        }
        if (peer->m_proof_relay == nullptr) {
            return;
        }

        // Only process the compact proofs if we requested them
        if (!peer->m_proof_relay->compactproofs_requested) {
            LogDebug(BCLog::AVALANCHE, "Ignoring unsollicited avaproofs\n");
            return;
        }
        peer->m_proof_relay->compactproofs_requested = false;

        avalanche::CompactProofs compactProofs;
        try {
            vRecv >> compactProofs;
        } catch (std::ios_base::failure &e) {
            // This compact proofs have non contiguous or overflowing indexes
            Misbehaving(*peer, "avaproofs-bad-indexes");
            return;
        }

        // If there are prefilled proofs, process them first
        for (const auto &prefilledProof : compactProofs.getPrefilledProofs()) {
            if (!ReceivedAvalancheProof(pfrom, *peer, prefilledProof.proof)) {
                // If we got an invalid proof, the peer is getting banned and we
                // can bail out.
                return;
            }
        }

        // If there is no shortid, avoid parsing/responding/accounting for the
        // message.
        if (compactProofs.getShortIDs().size() == 0) {
            return;
        }

        // To determine the chance that the number of entries in a bucket
        // exceeds N, we use the fact that the number of elements in a single
        // bucket is binomially distributed (with n = the number of shorttxids
        // S, and p = 1 / the number of buckets), that in the worst case the
        // number of buckets is equal to S (due to std::unordered_map having a
        // default load factor of 1.0), and that the chance for any bucket to
        // exceed N elements is at most buckets * (the chance that any given
        // bucket is above N elements). Thus:
        //   P(max_elements_per_bucket > N) <=
        //     S * (1 - cdf(binomial(n=S,p=1/S), N))
        // If we assume up to 21000000, allowing 15 elements per bucket should
        // only fail once per ~2.5 million avaproofs transfers (per peer and
        // connection).
        // TODO re-evaluate the bucket count to a more realistic value.
        // TODO: In the case of a shortid-collision, we should request all the
        // proofs which collided. For now, we only request one, which is not
        // that bad considering this event is expected to be very rare.
        auto shortIdProcessor =
            avalanche::ProofShortIdProcessor(compactProofs.getPrefilledProofs(),
                                             compactProofs.getShortIDs(), 15);

        if (shortIdProcessor.hasOutOfBoundIndex()) {
            // This should be catched by deserialization, but catch it here as
            // well as a good measure.
            Misbehaving(*peer, "avaproofs-bad-indexes");
            return;
        }
        if (!shortIdProcessor.isEvenlyDistributed()) {
            // This is suspicious, don't ban but bail out
            return;
        }

        std::vector<std::pair<avalanche::ProofId, bool>> remoteProofsStatus;
        auto matchKnownProof = [&](const avalanche::ProofRef &proof) {
            assert(proof);
            const avalanche::ProofId &proofid = proof->getId();
            uint64_t shortid = compactProofs.getShortID(proofid);

            int added = shortIdProcessor.matchKnownItem(shortid, proof);

            // On shortid collision (added < 0) present/absent is ambiguous;
            // leave this proof out of the remote snapshot for this round.
            // The compact slot is cleared so we request the full proof.
            if (added < 0) {
                return;
            }

            // Because we know the proof, we can determine if our peer has it
            // (added = 1) or not (added = 0) and update the remote proof status
            // accordingly.
            remoteProofsStatus.emplace_back(proofid, added > 0);
        };

        m_avalanche->withPeerManager([&](const avalanche::PeerManager &pm) {
            pm.forEachPeer([&](const avalanche::Peer &peer) {
                matchKnownProof(peer.proof);
                // Keep scanning all proofs so missing ones are detected.
                return true;
            });

            // Also match dangling proofs so compact avaproofs can refresh
            // remote presence for pullback without relying on sticky rows.
            pm.getDanglingProofPool().forEachProof(
                [&](const avalanche::ProofRef &proof) {
                    matchKnownProof(proof);
                });
        });

        avalanche::ProofsRequest req;
        for (size_t i = 0; i < compactProofs.size(); i++) {
            if (shortIdProcessor.getItem(i) == nullptr) {
                req.indices.push_back(i);
            }
        }

        MakeAndPushMessage(pfrom, NetMsgType::AVAPROOFSREQ, req);

        const NodeId nodeid = pfrom.GetId();

        // We want to keep a count of how many nodes we successfully requested
        // avaproofs from as this is used to determine when we are confident our
        // quorum is close enough to the other participants.
        m_avalanche->avaproofsSent(nodeid);

        // Only save remote proofs from stakers
        if (WITH_LOCK(pfrom.cs_avalanche_pubkey,
                      return pfrom.m_avalanche_pubkey.has_value())) {
            m_avalanche->withPeerManager(
                [&remoteProofsStatus, nodeid](avalanche::PeerManager &pm) {
                    // Full snapshot replace for this node.
                    pm.clearRemoteProofs(nodeid);
                    for (const auto &[proofid, present] : remoteProofsStatus) {
                        pm.saveRemoteProof(proofid, nodeid, present);
                    }
                });
        }

        return;
    }

    if (msg_type == NetMsgType::AVAPROOFSREQ) {
        if (peer->m_proof_relay == nullptr) {
            return;
        }

        avalanche::ProofsRequest proofreq;
        vRecv >> proofreq;

        auto requestedIndiceIt = proofreq.indices.begin();
        uint32_t treeIndice = 0;
        peer->m_proof_relay->sharedProofs.forEachLeaf([&](const auto &proof) {
            if (requestedIndiceIt == proofreq.indices.end()) {
                // No more indice to process
                return false;
            }

            if (treeIndice++ == *requestedIndiceIt) {
                MakeAndPushMessage(pfrom, NetMsgType::AVAPROOF, *proof);
                requestedIndiceIt++;
            }

            return true;
        });

        peer->m_proof_relay->sharedProofs = {};
        return;
    }

    if (msg_type == NetMsgType::GETADDR) {
        // This asymmetric behavior for inbound and outbound connections was
        // introduced to prevent a fingerprinting attack: an attacker can send
        // specific fake addresses to users' AddrMan and later request them by
        // sending getaddr messages. Making nodes which are behind NAT and can
        // only make outgoing connections ignore the getaddr message mitigates
        // the attack.
        if (!pfrom.IsInboundConn()) {
            LogDebug(BCLog::NET,
                     "Ignoring \"getaddr\" from %s connection. peer=%d\n",
                     pfrom.ConnectionTypeAsString(), pfrom.GetId());
            return;
        }

        // Since this must be an inbound connection, SetupAddressRelay will
        // never fail.
        Assume(SetupAddressRelay(pfrom, *peer));

        // Only send one GetAddr response per connection to reduce resource
        // waste and discourage addr stamping of INV announcements.
        if (peer->m_getaddr_recvd) {
            LogDebug(BCLog::NET, "Ignoring repeated \"getaddr\". peer=%d\n",
                     pfrom.GetId());
            return;
        }
        peer->m_getaddr_recvd = true;

        peer->m_addrs_to_send.clear();
        std::vector<CAddress> vAddr;
        const size_t maxAddrToSend = m_opts.max_addr_to_send;
        if (pfrom.HasPermission(NetPermissionFlags::Addr)) {
            vAddr = m_connman.GetAddresses(maxAddrToSend, MAX_PCT_ADDR_TO_SEND,
                                           /* network */ std::nullopt);
        } else {
            vAddr = m_connman.GetAddresses(pfrom, maxAddrToSend,
                                           MAX_PCT_ADDR_TO_SEND);
        }
        for (const CAddress &addr : vAddr) {
            PushAddress(*peer, addr);
        }
        return;
    }

    if (msg_type == NetMsgType::GETAVAADDR) {
        auto now = GetTime<std::chrono::seconds>();
        if (now < peer->m_next_getavaaddr) {
            // Prevent a peer from exhausting our resources by spamming
            // getavaaddr messages.
            return;
        }

        // Only accept a getavaaddr every GETAVAADDR_INTERVAL at most
        peer->m_next_getavaaddr = now + GETAVAADDR_INTERVAL;

        if (!SetupAddressRelay(pfrom, *peer)) {
            LogDebug(BCLog::AVALANCHE,
                     "Ignoring getavaaddr message from %s peer=%d\n",
                     pfrom.ConnectionTypeAsString(), pfrom.GetId());
            return;
        }

        using AvaNodeInfo = std::tuple<CAddress, NodeId, double>;
        auto availabilityScoreComparator = [](const AvaNodeInfo &lhs,
                                              const AvaNodeInfo &rhs) {
            double scoreLhs = std::get<double>(lhs);
            double scoreRhs = std::get<double>(rhs);

            if (scoreLhs != scoreRhs) {
                return scoreLhs > scoreRhs;
            }

            return std::get<NodeId>(lhs) < std::get<NodeId>(rhs);
        };

        // Get up to MAX_ADDR_TO_SEND addresses of the nodes which are the
        // most active in the avalanche network. Account for 0 availability as
        // well so we can send addresses even if we did not start polling yet.
        std::set<AvaNodeInfo, decltype(availabilityScoreComparator)> avaNodes(
            availabilityScoreComparator);
        m_connman.ForEachNode([&](const CNode *pnode) {
            const double score = pnode->getAvailabilityScore();
            if (!pnode->m_avalanche_enabled || score < 0.) {
                return;
            }

            avaNodes.insert(AvaNodeInfo{pnode->addr, pnode->GetId(), score});
            if (avaNodes.size() > m_opts.max_addr_to_send) {
                avaNodes.erase(std::prev(avaNodes.end()));
            }
        });

        peer->m_addrs_to_send.clear();
        for (const auto &nodeInfo : avaNodes) {
            PushAddress(*peer, std::get<CAddress>(nodeInfo));
        }

        return;
    }

    if (msg_type == NetMsgType::MEMPOOL) {
        if (!(peer->m_our_services & NODE_BLOOM) &&
            !pfrom.HasPermission(NetPermissionFlags::Mempool)) {
            if (!pfrom.HasPermission(NetPermissionFlags::NoBan)) {
                LogDebug(BCLog::NET,
                         "mempool request with bloom filters disabled, "
                         "disconnect peer=%d\n",
                         pfrom.GetId());
                pfrom.fDisconnect = true;
            }
            return;
        }

        if (m_connman.OutboundTargetReached(false) &&
            !pfrom.HasPermission(NetPermissionFlags::Mempool)) {
            if (!pfrom.HasPermission(NetPermissionFlags::NoBan)) {
                LogDebug(BCLog::NET,
                         "mempool request with bandwidth limit reached, "
                         "disconnect peer=%d\n",
                         pfrom.GetId());
                pfrom.fDisconnect = true;
            }
            return;
        }

        if (auto tx_relay = peer->GetTxRelay()) {
            LOCK(tx_relay->m_tx_inventory_mutex);
            tx_relay->m_send_mempool = true;
        }
        return;
    }

    if (msg_type == NetMsgType::PING) {
        if (pfrom.GetCommonVersion() > BIP0031_VERSION) {
            uint64_t nonce = 0;
            vRecv >> nonce;
            // Echo the message back with the nonce. This allows for two useful
            // features:
            //
            // 1) A remote node can quickly check if the connection is
            // operational.
            // 2) Remote nodes can measure the latency of the network thread. If
            // this node is overloaded it won't respond to pings quickly and the
            // remote node can avoid sending us more work, like chain download
            // requests.
            //
            // The nonce stops the remote getting confused between different
            // pings: without it, if the remote node sends a ping once per
            // second and this node takes 5 seconds to respond to each, the 5th
            // ping the remote sends would appear to return very quickly.
            MakeAndPushMessage(pfrom, NetMsgType::PONG, nonce);
        }
        return;
    }

    if (msg_type == NetMsgType::PONG) {
        const auto ping_end = time_received;
        uint64_t nonce = 0;
        size_t nAvail = vRecv.in_avail();
        bool bPingFinished = false;
        std::string sProblem;

        if (nAvail >= sizeof(nonce)) {
            vRecv >> nonce;

            // Only process pong message if there is an outstanding ping (old
            // ping without nonce should never pong)
            if (peer->m_ping_nonce_sent != 0) {
                if (nonce == peer->m_ping_nonce_sent) {
                    // Matching pong received, this ping is no longer
                    // outstanding
                    bPingFinished = true;
                    const auto ping_time = ping_end - peer->m_ping_start.load();
                    if (ping_time.count() >= 0) {
                        // Let connman know about this successful ping-pong
                        pfrom.PongReceived(ping_time);
                        MaybeAnnounceSnowstormPeer(pfrom, *peer);
                        if (auto *metrics{node::GetNodeMetrics()}) {
                            metrics->p2p_ping_seconds.RecordDuration(
                                ping_time, pfrom.MetricTransport());
                        }
                    } else {
                        // This should never happen
                        sProblem = "Timing mishap";
                    }
                } else {
                    // Nonce mismatches are normal when pings are overlapping
                    sProblem = "Nonce mismatch";
                    if (nonce == 0) {
                        // This is most likely a bug in another implementation
                        // somewhere; cancel this ping
                        bPingFinished = true;
                        sProblem = "Nonce zero";
                    }
                }
            } else {
                sProblem = "Unsolicited pong without ping";
            }
        } else {
            // This is most likely a bug in another implementation somewhere;
            // cancel this ping
            bPingFinished = true;
            sProblem = "Short payload";
        }

        if (!(sProblem.empty())) {
            LogDebug(BCLog::NET,
                     "pong peer=%d: %s, %x expected, %x received, %u bytes\n",
                     pfrom.GetId(), sProblem, peer->m_ping_nonce_sent, nonce,
                     nAvail);
        }
        if (bPingFinished) {
            peer->m_ping_nonce_sent = 0;
        }
        return;
    }

    if (msg_type == NetMsgType::FILTERLOAD) {
        if (!(peer->m_our_services & NODE_BLOOM)) {
            LogDebug(BCLog::NET,
                     "filterload received despite not offering bloom services "
                     "from peer=%d; disconnecting\n",
                     pfrom.GetId());
            pfrom.fDisconnect = true;
            return;
        }
        CBloomFilter filter;
        vRecv >> filter;

        if (!filter.IsWithinSizeConstraints()) {
            // There is no excuse for sending a too-large filter
            Misbehaving(*peer, "too-large bloom filter");
        } else if (auto tx_relay = peer->GetTxRelay()) {
            {
                LOCK(tx_relay->m_bloom_filter_mutex);
                tx_relay->m_bloom_filter.reset(new CBloomFilter(filter));
                tx_relay->m_relay_txs = true;
            }
            pfrom.m_bloom_filter_loaded = true;
        }
        return;
    }

    if (msg_type == NetMsgType::FILTERADD) {
        if (!(peer->m_our_services & NODE_BLOOM)) {
            LogDebug(BCLog::NET,
                     "filteradd received despite not offering bloom services "
                     "from peer=%d; disconnecting\n",
                     pfrom.GetId());
            pfrom.fDisconnect = true;
            return;
        }
        std::vector<uint8_t> vData;
        vRecv >> vData;

        // Nodes must NEVER send a data item > 520 bytes (the max size for a
        // script data object, and thus, the maximum size any matched object can
        // have) in a filteradd message.
        bool bad = false;
        if (vData.size() > MAX_SCRIPT_ELEMENT_SIZE) {
            bad = true;
        } else if (auto tx_relay = peer->GetTxRelay()) {
            LOCK(tx_relay->m_bloom_filter_mutex);
            if (tx_relay->m_bloom_filter) {
                tx_relay->m_bloom_filter->insert(vData);
            } else {
                bad = true;
            }
        }
        if (bad) {
            // The structure of this code doesn't really allow for a good error
            // code. We'll go generic.
            Misbehaving(*peer, "bad filteradd message");
        }
        return;
    }

    if (msg_type == NetMsgType::FILTERCLEAR) {
        if (!(peer->m_our_services & NODE_BLOOM)) {
            LogDebug(BCLog::NET,
                     "filterclear received despite not offering bloom services "
                     "from peer=%d; disconnecting\n",
                     pfrom.GetId());
            pfrom.fDisconnect = true;
            return;
        }
        auto tx_relay = peer->GetTxRelay();
        if (!tx_relay) {
            return;
        }

        {
            LOCK(tx_relay->m_bloom_filter_mutex);
            tx_relay->m_bloom_filter = nullptr;
            tx_relay->m_relay_txs = true;
        }
        pfrom.m_bloom_filter_loaded = false;
        pfrom.m_relays_txs = true;
        return;
    }

    if (msg_type == NetMsgType::FEEFILTER) {
        Amount newFeeFilter = Amount::zero();
        vRecv >> newFeeFilter;
        if (MoneyRange(newFeeFilter)) {
            if (auto tx_relay = peer->GetTxRelay()) {
                tx_relay->m_fee_filter_received = newFeeFilter;
            }
            LogEvent(BCLog::NET, "peer_fee_filter_received",
                     "received: feefilter of {fee_rate} from peer={peer_id}")
                .Field(BCLog::LogField::FeeRate, CFeeRate(newFeeFilter))
                .Field(BCLog::LogField::PeerId, pfrom.GetId());
        }
        return;
    }

    if (msg_type == NetMsgType::GETCFILTERS) {
        ProcessGetCFilters(pfrom, *peer, vRecv);
        return;
    }

    if (msg_type == NetMsgType::GETCFHEADERS) {
        ProcessGetCFHeaders(pfrom, *peer, vRecv);
        return;
    }

    if (msg_type == NetMsgType::GETCFCHECKPT) {
        ProcessGetCFCheckPt(pfrom, *peer, vRecv);
        return;
    }

    if (msg_type == NetMsgType::NOTFOUND) {
        std::vector<CInv> vInv;
        vRecv >> vInv;
        // A peer might send up to 1 notfound per getdata request, but no more
        if (vInv.size() <= PROOF_REQUEST_PARAMS.max_peer_announcements +
                               TX_REQUEST_PARAMS.max_peer_announcements +
                               MAX_BLOCKS_IN_TRANSIT_PER_PEER) {
            for (CInv &inv : vInv) {
                if (inv.IsMsgTx()) {
                    // If we receive a NOTFOUND message for a tx we requested,
                    // mark the announcement for it as completed in
                    // InvRequestTracker.
                    LOCK(cs_txrequest);
                    m_txrequest.ReceivedResponse(pfrom.GetId(), TxId(inv.hash));
                    continue;
                }
                if (inv.IsMsgProof()) {
                    if (!m_avalanche) {
                        continue;
                    }
                    LOCK(cs_proofrequest);
                    m_proofrequest.ReceivedResponse(
                        pfrom.GetId(), avalanche::ProofId(inv.hash));
                }
            }
        }
        return;
    }

    // Ignore unknown commands for extensibility
    LogDebug(BCLog::NET, "Unknown command \"%s\" from peer=%d\n",
             SanitizeString(msg_type), pfrom.GetId());
    return;
}

static void CountDiscouragement(node::DiscourageOutcome outcome) {
    if (auto *metrics{node::GetNodeMetrics()}) {
        metrics->p2p_discouragements.Add(size_t(outcome));
    }
}

bool PeerManagerImpl::MaybeDiscourageAndDisconnect(CNode &pnode, Peer &peer) {
    {
        LOCK(peer.m_misbehavior_mutex);

        // There's nothing to do if the m_should_discourage flag isn't set
        if (!peer.m_should_discourage) {
            return false;
        }

        peer.m_should_discourage = false;
    } // peer.m_misbehavior_mutex

    if (pnode.HasPermission(NetPermissionFlags::NoBan)) {
        // We never disconnect or discourage peers for bad behavior if they have
        // NetPermissionFlags::NoBan permission
        LogInfoEvent(BCLog::ALL, "peer_noban_punishment_skipped",
                     "Warning: not punishing noban peer {peer_id}!")
            .Field(BCLog::LogField::PeerId, peer.m_id);
        CountDiscouragement(node::DiscourageOutcome::EXEMPT_NOBAN);
        return false;
    }

    if (pnode.IsManualConn()) {
        // We never disconnect or discourage manual peers for bad behavior
        LogInfoEvent(
            BCLog::ALL, "peer_manual_punishment_skipped",
            "Warning: not punishing manually connected peer {peer_id}!")
            .Field(BCLog::LogField::PeerId, peer.m_id);
        CountDiscouragement(node::DiscourageOutcome::EXEMPT_MANUAL);
        return false;
    }

    if (pnode.addr.IsLocal()) {
        // We disconnect local peers for bad behavior but don't discourage
        // (since that would discourage all peers on the same local address)
        LogDebug(BCLog::NET,
                 "Warning: disconnecting but not discouraging %s peer %d!\n",
                 pnode.m_inbound_onion ? "inbound onion" : "local", peer.m_id);
        CountDiscouragement(node::DiscourageOutcome::DISCONNECTED_LOCAL);
        pnode.fDisconnect = true;
        return true;
    }

    // Normal case: Disconnect the peer and discourage all nodes sharing the
    // address
    LogDebug(BCLog::NET, "Disconnecting and discouraging peer %d!\n",
             peer.m_id);
    CountDiscouragement(node::DiscourageOutcome::DISCOURAGED);
    if (m_banman) {
        m_banman->Discourage(pnode.addr);
    }
    m_connman.DisconnectNode(pnode.addr);
    return true;
}

bool PeerManagerImpl::ProcessMessages(const Config &config, CNode *pfrom,
                                      std::atomic<bool> &interruptMsgProc) {
    AssertLockHeld(g_msgproc_mutex);

    PeerRef peer = GetPeerRef(pfrom->GetId());
    if (peer == nullptr) {
        return false;
    }

    {
        LOCK(peer->m_getdata_requests_mutex);
        if (!peer->m_getdata_requests.empty()) {
            ProcessGetData(config, *pfrom, *peer, interruptMsgProc);
        }
    }

    // Verdicts from the admission thread come first: serially they would
    // have been handled before anything that follows.
    const bool parallel_admission = m_tx_admission_running.load();
    const bool admission_progress =
        parallel_admission && ProcessTxAdmissionDone();

    const bool processed_orphan = ProcessOrphanTx(config, *peer);

    if (pfrom->fDisconnect) {
        return false;
    }

    if (processed_orphan) {
        return true;
    }

    // this maintains the order of responses and prevents m_getdata_requests to
    // grow unbounded
    {
        LOCK(peer->m_getdata_requests_mutex);
        if (!peer->m_getdata_requests.empty()) {
            return true;
        }
    }

    // Don't bother if send buffer is too full to respond anyway
    if (pfrom->fPauseSend) {
        return admission_progress;
    }

    std::optional<std::pair<CNetMessage, bool>> poll_result;
    if (parallel_admission) {
        // Transactions waiting for an earlier copy's verdict or for room in
        // the admission queue go first, in order.
        if (!peer->m_tx_admission_held_txs.empty()) {
            bool any_queued = false;
            while (!peer->m_tx_admission_held_txs.empty() &&
                   QueueTxForAdmission(*pfrom, peer,
                                       peer->m_tx_admission_held_txs.front(),
                                       /*count_full=*/false,
                                       /*notify=*/false)) {
                peer->m_tx_admission_held_txs.pop_front();
                any_queued = true;
            }
            const bool held_empty = peer->m_tx_admission_held_txs.empty();
            if (held_empty) {
                peer->m_tx_admission_held_budgets.clear();
            }
            if (any_queued) {
                m_tx_admission_queue->Notify();
            }
            return held_empty || admission_progress;
        }
        if (peer->m_tx_admission_exception) {
            if (peer->m_tx_admission_pending > 0) {
                return admission_progress;
            }
            const auto failure = std::exchange(peer->m_tx_admission_exception,
                                               std::exception_ptr{});
            // Serial coalescing processes its decoded prefix before reporting
            // malformed data. Punishing earlier could disconnect the sender
            // and discard already decoded, valid transactions in admission.
            try {
                std::rethrow_exception(failure);
            } catch (const std::ios_base::failure &e) {
                Misbehaving(*peer, "malformed coalesced TX message");
                LogDebug(BCLog::NET, "coalesced TX exception: %s\n", e.what());
            } catch (const std::exception &e) {
                LogDebug(BCLog::NET, "coalesced TX exception: %s\n", e.what());
            } catch (...) {
                LogDebug(BCLog::NET, "coalesced TX unknown exception\n");
            }
            return true;
        }
        // Then a message that arrived after this peer's pending
        // transactions, once they all have verdicts.
        if (peer->m_tx_admission_held_msg) {
            if (peer->m_tx_admission_pending > 0) {
                return admission_progress;
            }
            poll_result.emplace(std::move(*peer->m_tx_admission_held_msg),
                                /*more=*/true);
            peer->m_tx_admission_held_msg.reset();
        }
    }
    if (!poll_result) {
        poll_result = pfrom->PollMessage();
    }
    if (!poll_result) {
        // No message to process
        return admission_progress;
    }

    CNetMessage &msg{poll_result->first};
    bool fMoreWork = poll_result->second || admission_progress;

    const bool admit_in_parallel =
        parallel_admission && msg.m_type == NetMsgType::TX &&
        !RejectIncomingTxs(*pfrom) && !m_chainman.IsInitialBlockDownload();
    // Short-ID relay does not depend on the verdicts: announcements and requests
    // change no mempool state, and a response joins the queue behind this
    // peer's earlier transactions. A response the retained budget cannot take
    // would be validated serially, overtaking them, so it waits instead.
    const bool pipeline_short_id_relay =
        parallel_admission && !RejectIncomingTxs(*pfrom) &&
        !m_chainman.IsInitialBlockDownload() &&
        (msg.m_type == NetMsgType::INVSHORT ||
         msg.m_type == NetMsgType::GETSHORTTX ||
         (msg.m_type == NetMsgType::SHORTTX &&
          m_tx_admission_retained_budget.HasRoom(msg.m_recv.size())));
    // Reconciliation mustn't wait for a slow validation, and Snowstorm's
    // messages don't change the mempool on this thread.
    const bool snowstorm_message =
        node::GetSnowstorm() && node::IsSnowstormMessage(msg.m_type);
    if (parallel_admission && !admit_in_parallel && !pipeline_short_id_relay &&
        !snowstorm_message && peer->m_tx_admission_pending > 0) {
        // Keep this peer's message order: handle it after the verdicts.
        peer->m_tx_admission_held_msg.emplace(std::move(msg));
        return admission_progress;
    }

    TRACE6(net, inbound_message, pfrom->GetId(), pfrom->m_addr_name.c_str(),
           pfrom->ConnectionTypeAsString().c_str(), msg.m_type.c_str(),
           msg.m_recv.size(), msg.m_recv.data());

    if (m_opts.capture_messages) {
        CaptureMessage(pfrom->addr, msg.m_type, MakeUCharSpan(msg.m_recv),
                       /*is_incoming=*/true);
    }

    try {
        // Sample one dispatch turn in sixteen. A turn may coalesce a
        // contiguous transaction or Avalanche-response batch; preserve that
        // processing path and attribute the total time to its initial type.
        std::optional<SteadyClock::time_point> timed;
        auto *metrics{node::GetNodeMetrics()};
        const size_t timed_type{
            metrics ? node::MetricMsgTypeIndex(msg.m_type) : 0};
        if (metrics &&
            ++m_metrics_message_count % METRICS_P2P_TIMING_SAMPLE == 0) {
            timed = SteadyClock::now();
        }
        if (admit_in_parallel) {
            // Read this and directly following TX messages, then queue them
            // for the admission thread in order. A non-TX message ends the
            // run and waits for their verdicts.
            static constexpr size_t MAX_COALESCED_TX_MESSAGES = 256;
            std::vector<CTransactionRef> received;
            CTransactionRef first_tx;
            msg.m_recv >> first_tx;
            received.push_back(std::move(first_tx));
            std::exception_ptr malformed;
            while (fMoreWork && received.size() < MAX_COALESCED_TX_MESSAGES &&
                   !interruptMsgProc && !pfrom->fDisconnect &&
                   !pfrom->fPauseSend) {
                auto next_poll = pfrom->PollMessage();
                if (!next_poll) {
                    fMoreWork = false;
                    break;
                }
                CNetMessage &next_msg = next_poll->first;
                fMoreWork = next_poll->second;

                TRACE6(net, inbound_message, pfrom->GetId(),
                       pfrom->m_addr_name.c_str(),
                       pfrom->ConnectionTypeAsString().c_str(),
                       next_msg.m_type.c_str(), next_msg.m_recv.size(),
                       next_msg.m_recv.data());

                if (m_opts.capture_messages) {
                    CaptureMessage(pfrom->addr, next_msg.m_type,
                                   MakeUCharSpan(next_msg.m_recv),
                                   /*is_incoming=*/true);
                }

                if (next_msg.m_type != NetMsgType::TX) {
                    peer->m_tx_admission_held_msg.emplace(std::move(next_msg));
                    break;
                }
                CTransactionRef ptx;
                try {
                    next_msg.m_recv >> ptx;
                } catch (...) {
                    // Queue the decoded prefix, then report as below.
                    malformed = std::current_exception();
                    break;
                }
                received.push_back(std::move(ptx));
            }
            for (const auto &ptx : received) {
                AddKnownTx(*peer, ptx->GetId());
            }
            bool any_queued = false;
            for (auto &ptx : received) {
                if (!peer->m_tx_admission_held_txs.empty() ||
                    !QueueTxForAdmission(*pfrom, peer, ptx,
                                         /*count_full=*/true,
                                         /*notify=*/false)) {
                    peer->m_tx_admission_held_txs.push_back(std::move(ptx));
                } else {
                    any_queued = true;
                }
            }
            if (any_queued) {
                m_tx_admission_queue->Notify();
            }
            if (malformed) {
                peer->m_tx_admission_exception = malformed;
                fMoreWork = true;
            }
        } else if (msg.m_type == NetMsgType::TX && fMoreWork &&
                   !RejectIncomingTxs(*pfrom) &&
                   !m_chainman.IsInitialBlockDownload()) {
            // Coalesce contiguous NetMsgType::TX messages queued from this peer
            // into a single ProcessTxBatch call to avoid per-TX cs_main lock
            // bounce and per-TX validation overhead during solicited TX bursts.
            static constexpr size_t MAX_COALESCED_TX_MESSAGES = 256;
            std::vector<CTransactionRef> tx_batch;
            tx_batch.reserve(64);
            CTransactionRef first_tx;
            msg.m_recv >> first_tx;
            tx_batch.push_back(std::move(first_tx));

            std::optional<CNetMessage> trailing_non_tx_msg;
            while (fMoreWork && tx_batch.size() < MAX_COALESCED_TX_MESSAGES &&
                   !interruptMsgProc && !pfrom->fDisconnect &&
                   !pfrom->fPauseSend) {
                auto next_poll = pfrom->PollMessage();
                if (!next_poll) {
                    fMoreWork = false;
                    break;
                }
                CNetMessage &next_msg = next_poll->first;
                fMoreWork = next_poll->second;

                TRACE6(net, inbound_message, pfrom->GetId(),
                       pfrom->m_addr_name.c_str(),
                       pfrom->ConnectionTypeAsString().c_str(),
                       next_msg.m_type.c_str(), next_msg.m_recv.size(),
                       next_msg.m_recv.data());

                if (m_opts.capture_messages) {
                    CaptureMessage(pfrom->addr, next_msg.m_type,
                                   MakeUCharSpan(next_msg.m_recv),
                                   /*is_incoming=*/true);
                }

                if (next_msg.m_type == NetMsgType::TX) {
                    CTransactionRef ptx;
                    try {
                        next_msg.m_recv >> ptx;
                    } catch (const std::ios_base::failure &) {
                        ProcessTxBatch(*pfrom, *peer, tx_batch);
                        Misbehaving(*peer, "malformed coalesced TX message");
                        throw;
                    } catch (...) {
                        // Resource/runtime failures must not discard the
                        // already decoded prefix or blame valid messages.
                        ProcessTxBatch(*pfrom, *peer, tx_batch);
                        throw;
                    }
                    tx_batch.push_back(std::move(ptx));
                } else {
                    trailing_non_tx_msg.emplace(std::move(next_msg));
                    break;
                }
            }

            ProcessTxBatch(*pfrom, *peer, tx_batch);

            if (trailing_non_tx_msg && !interruptMsgProc &&
                !pfrom->fDisconnect) {
                ProcessMessage(config, *pfrom, trailing_non_tx_msg->m_type,
                               trailing_non_tx_msg->m_recv,
                               trailing_non_tx_msg->m_time, interruptMsgProc);
            }
        } else if (msg.m_type == NetMsgType::AVARESPONSE && fMoreWork &&
                   m_avalanche && pfrom->fSuccessfullyConnected) {
            static constexpr size_t MAX_COALESCED_AVARESPONSE_MESSAGES = 64;
            std::vector<CNetMessage> ava_batch;
            ava_batch.reserve(16);
            ava_batch.push_back(std::move(msg));

            std::optional<CNetMessage> trailing_non_ava_msg;
            while (fMoreWork &&
                   ava_batch.size() < MAX_COALESCED_AVARESPONSE_MESSAGES &&
                   !interruptMsgProc && !pfrom->fDisconnect &&
                   !pfrom->fPauseSend) {
                auto next_poll = pfrom->PollMessage();
                if (!next_poll) {
                    fMoreWork = false;
                    break;
                }
                CNetMessage &next_msg = next_poll->first;
                fMoreWork = next_poll->second;

                TRACE6(net, inbound_message, pfrom->GetId(),
                       pfrom->m_addr_name.c_str(),
                       pfrom->ConnectionTypeAsString().c_str(),
                       next_msg.m_type.c_str(), next_msg.m_recv.size(),
                       next_msg.m_recv.data());

                if (m_opts.capture_messages) {
                    CaptureMessage(pfrom->addr, next_msg.m_type,
                                   MakeUCharSpan(next_msg.m_recv),
                                   /*is_incoming=*/true);
                }

                if (next_msg.m_type == NetMsgType::AVARESPONSE) {
                    ava_batch.push_back(std::move(next_msg));
                } else {
                    trailing_non_ava_msg.emplace(std::move(next_msg));
                    break;
                }
            }

            ProcessAvaResponseBatch(config, *pfrom, *peer, ava_batch,
                                    interruptMsgProc);

            if (trailing_non_ava_msg && !interruptMsgProc &&
                !pfrom->fDisconnect) {
                ProcessMessage(config, *pfrom, trailing_non_ava_msg->m_type,
                               trailing_non_ava_msg->m_recv,
                               trailing_non_ava_msg->m_time, interruptMsgProc);
            }
        } else {
            ProcessMessage(config, *pfrom, msg.m_type, msg.m_recv, msg.m_time,
                           interruptMsgProc);
        }
        if (timed) {
            metrics->p2p_message_handling_seconds.RecordDuration(
                SteadyClock::now() - *timed, timed_type);
        }
        if (interruptMsgProc) {
            return false;
        }

        {
            LOCK(peer->m_getdata_requests_mutex);
            if (!peer->m_getdata_requests.empty()) {
                fMoreWork = true;
            }
        }
        // Does this peer has an orphan ready to reconsider?
        // (Note: we may have provided a parent for an orphan provided by
        // another peer that was already processed; in that case, the extra work
        // may not be noticed, possibly resulting in an unnecessary 100ms delay)
        if (m_mempool.withOrphanage([&peer](TxOrphanage &orphanage) {
                return orphanage.HaveTxToReconsider(peer->m_id);
            })) {
            fMoreWork = true;
        }
    } catch (const std::exception &e) {
        LogDebug(BCLog::NET, "%s(%s, %u bytes): Exception '%s' (%s) caught\n",
                 __func__, SanitizeString(msg.m_type), msg.m_message_size,
                 e.what(), typeid(e).name());
    } catch (...) {
        LogDebug(BCLog::NET, "%s(%s, %u bytes): Unknown exception caught\n",
                 __func__, SanitizeString(msg.m_type), msg.m_message_size);
    }

    return fMoreWork;
}

void PeerManagerImpl::ConsiderEviction(CNode &pto, Peer &peer,
                                       std::chrono::seconds time_in_seconds) {
    AssertLockHeld(cs_main);

    CNodeState &state = *State(pto.GetId());

    if (!state.m_chain_sync.m_protect && pto.IsOutboundOrBlockRelayConn() &&
        state.fSyncStarted) {
        // This is an outbound peer subject to disconnection if they don't
        // announce a block with as much work as the current tip within
        // CHAIN_SYNC_TIMEOUT + HEADERS_RESPONSE_TIME seconds (note: if their
        // chain has more work than ours, we should sync to it, unless it's
        // invalid, in which case we should find that out and disconnect from
        // them elsewhere).
        if (state.pindexBestKnownBlock != nullptr &&
            state.pindexBestKnownBlock->nChainWork >=
                m_chainman.ActiveChain().Tip()->nChainWork) {
            if (state.m_chain_sync.m_timeout != 0s) {
                state.m_chain_sync.m_timeout = 0s;
                state.m_chain_sync.m_work_header = nullptr;
                state.m_chain_sync.m_sent_getheaders = false;
            }
        } else if (state.m_chain_sync.m_timeout == 0s ||
                   (state.m_chain_sync.m_work_header != nullptr &&
                    state.pindexBestKnownBlock != nullptr &&
                    state.pindexBestKnownBlock->nChainWork >=
                        state.m_chain_sync.m_work_header->nChainWork)) {
            // Our best block known by this peer is behind our tip, and we're
            // either noticing that for the first time, OR this peer was able to
            // catch up to some earlier point where we checked against our tip.
            // Either way, set a new timeout based on current tip.
            state.m_chain_sync.m_timeout = time_in_seconds + CHAIN_SYNC_TIMEOUT;
            state.m_chain_sync.m_work_header = m_chainman.ActiveChain().Tip();
            state.m_chain_sync.m_sent_getheaders = false;
        } else if (state.m_chain_sync.m_timeout > 0s &&
                   time_in_seconds > state.m_chain_sync.m_timeout) {
            // No evidence yet that our peer has synced to a chain with work
            // equal to that of our tip, when we first detected it was behind.
            // Send a single getheaders message to give the peer a chance to
            // update us.
            if (state.m_chain_sync.m_sent_getheaders) {
                // They've run out of time to catch up!
                LogPrintf(
                    "Disconnecting outbound peer %d for old chain, best known "
                    "block = %s\n",
                    pto.GetId(),
                    state.pindexBestKnownBlock != nullptr
                        ? state.pindexBestKnownBlock->GetBlockHash().ToString()
                        : "<none>");
                pto.fDisconnect = true;
            } else {
                assert(state.m_chain_sync.m_work_header);
                // Here, we assume that the getheaders message goes out,
                // because it'll either go out or be skipped because of a
                // getheaders in-flight already, in which case the peer should
                // still respond to us with a sufficiently high work chain tip.
                MaybeSendGetHeaders(
                    pto, GetLocator(state.m_chain_sync.m_work_header->pprev),
                    peer);
                LogDebug(
                    BCLog::NET,
                    "sending getheaders to outbound peer=%d to verify chain "
                    "work (current best known block:%s, benchmark blockhash: "
                    "%s)\n",
                    pto.GetId(),
                    state.pindexBestKnownBlock != nullptr
                        ? state.pindexBestKnownBlock->GetBlockHash().ToString()
                        : "<none>",
                    state.m_chain_sync.m_work_header->GetBlockHash()
                        .ToString());
                state.m_chain_sync.m_sent_getheaders = true;
                // Bump the timeout to allow a response, which could clear the
                // timeout (if the response shows the peer has synced), reset
                // the timeout (if the peer syncs to the required work but not
                // to our tip), or result in disconnect (if we advance to the
                // timeout and pindexBestKnownBlock has not sufficiently
                // progressed)
                state.m_chain_sync.m_timeout =
                    time_in_seconds + HEADERS_RESPONSE_TIME;
            }
        }
    }
}

void PeerManagerImpl::EvictExtraOutboundPeers(std::chrono::seconds now) {
    // If we have any extra block-relay-only peers, disconnect the youngest
    // unless it's given us a block -- in which case, compare with the
    // second-youngest, and out of those two, disconnect the peer who least
    // recently gave us a block.
    // The youngest block-relay-only peer would be the extra peer we connected
    // to temporarily in order to sync our tip; see net.cpp.
    // Note that we use higher nodeid as a measure for most recent connection.
    if (m_connman.GetExtraBlockRelayCount() > 0) {
        std::pair<NodeId, std::chrono::seconds> youngest_peer{-1, 0},
            next_youngest_peer{-1, 0};

        m_connman.ForEachNode([&](CNode *pnode) {
            if (!pnode->IsBlockOnlyConn() || pnode->fDisconnect) {
                return;
            }
            if (pnode->GetId() > youngest_peer.first) {
                next_youngest_peer = youngest_peer;
                youngest_peer.first = pnode->GetId();
                youngest_peer.second = pnode->m_last_block_time;
            }
        });

        NodeId to_disconnect = youngest_peer.first;
        if (youngest_peer.second > next_youngest_peer.second) {
            // Our newest block-relay-only peer gave us a block more recently;
            // disconnect our second youngest.
            to_disconnect = next_youngest_peer.first;
        }

        m_connman.ForNode(
            to_disconnect,
            [&](CNode *pnode) EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
                AssertLockHeld(::cs_main);
                // Make sure we're not getting a block right now, and that we've
                // been connected long enough for this eviction to happen at
                // all. Note that we only request blocks from a peer if we learn
                // of a valid headers chain with at least as much work as our
                // tip.
                CNodeState *node_state = State(pnode->GetId());
                if (node_state == nullptr ||
                    (now - pnode->m_connected >= MINIMUM_CONNECT_TIME &&
                     node_state->vBlocksInFlight.empty())) {
                    pnode->fDisconnect = true;
                    LogDebug(BCLog::NET,
                             "disconnecting extra block-relay-only peer=%d "
                             "(last block received at time %d)\n",
                             pnode->GetId(),
                             count_seconds(pnode->m_last_block_time));
                    return true;
                } else {
                    LogDebug(
                        BCLog::NET,
                        "keeping block-relay-only peer=%d chosen for eviction "
                        "(connect time: %d, blocks_in_flight: %d)\n",
                        pnode->GetId(), count_seconds(pnode->m_connected),
                        node_state->vBlocksInFlight.size());
                }
                return false;
            });
    }

    // Check whether we have too many OUTBOUND_FULL_RELAY peers
    if (m_connman.GetExtraFullOutboundCount() <= 0) {
        return;
    }

    // If we have more OUTBOUND_FULL_RELAY peers than we target, disconnect one.
    // Pick the OUTBOUND_FULL_RELAY peer that least recently announced us a new
    // block, with ties broken by choosing the more recent connection (higher
    // node id)
    NodeId worst_peer = -1;
    int64_t oldest_block_announcement = std::numeric_limits<int64_t>::max();

    m_connman.ForEachNode([&](CNode *pnode) EXCLUSIVE_LOCKS_REQUIRED(
                              ::cs_main) {
        AssertLockHeld(::cs_main);

        // Only consider OUTBOUND_FULL_RELAY peers that are not already marked
        // for disconnection
        if (!pnode->IsFullOutboundConn() || pnode->fDisconnect) {
            return;
        }
        CNodeState *state = State(pnode->GetId());
        if (state == nullptr) {
            // shouldn't be possible, but just in case
            return;
        }
        // Don't evict our protected peers
        if (state->m_chain_sync.m_protect) {
            return;
        }
        if (state->m_last_block_announcement < oldest_block_announcement ||
            (state->m_last_block_announcement == oldest_block_announcement &&
             pnode->GetId() > worst_peer)) {
            worst_peer = pnode->GetId();
            oldest_block_announcement = state->m_last_block_announcement;
        }
    });

    if (worst_peer == -1) {
        return;
    }

    bool disconnected = m_connman.ForNode(
        worst_peer, [&](CNode *pnode) EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
            AssertLockHeld(::cs_main);

            // Only disconnect a peer that has been connected to us for some
            // reasonable fraction of our check-frequency, to give it time for
            // new information to have arrived. Also don't disconnect any peer
            // we're trying to download a block from.
            CNodeState &state = *State(pnode->GetId());
            if (now - pnode->m_connected > MINIMUM_CONNECT_TIME &&
                state.vBlocksInFlight.empty()) {
                LogDebug(BCLog::NET,
                         "disconnecting extra outbound peer=%d (last block "
                         "announcement received at time %d)\n",
                         pnode->GetId(), oldest_block_announcement);
                pnode->fDisconnect = true;
                return true;
            } else {
                LogDebug(BCLog::NET,
                         "keeping outbound peer=%d chosen for eviction "
                         "(connect time: %d, blocks_in_flight: %d)\n",
                         pnode->GetId(), count_seconds(pnode->m_connected),
                         state.vBlocksInFlight.size());
                return false;
            }
        });

    if (disconnected) {
        // If we disconnected an extra peer, that means we successfully
        // connected to at least one peer after the last time we detected a
        // stale tip. Don't try any more extra peers until we next detect a
        // stale tip, to limit the load we put on the network from these extra
        // connections.
        m_connman.SetTryNewOutboundPeer(false);
    }
}

void PeerManagerImpl::CheckForStaleTipAndEvictPeers() {
    LOCK(cs_main);

    auto now{GetTime<std::chrono::seconds>()};

    EvictExtraOutboundPeers(now);

    if (now > m_stale_tip_check_time) {
        // Check whether our tip is stale, and if so, allow using an extra
        // outbound peer.
        if (!m_chainman.m_blockman.LoadingBlocks() &&
            m_connman.GetNetworkActive() && m_connman.GetUseAddrmanOutgoing() &&
            TipMayBeStale()) {
            LogInfoEvent(
                BCLog::ALL, "chain_tip_stale_extra_peer_requested",
                "Potential stale tip detected, will try using extra outbound peer (last tip update: {tip_age_seconds} seconds ago)")
                .Field(BCLog::LogField::TipAgeSeconds,
                       count_seconds(now - m_last_tip_update.load()));
            m_connman.SetTryNewOutboundPeer(true);
        } else if (m_connman.GetTryNewOutboundPeer()) {
            m_connman.SetTryNewOutboundPeer(false);
        }
        m_stale_tip_check_time = now + STALE_CHECK_INTERVAL;
    }

    if (!m_initial_sync_finished && CanDirectFetch()) {
        m_connman.StartExtraBlockRelayPeers();
        m_initial_sync_finished = true;
    }
}

void PeerManagerImpl::MaybeSendPing(CNode &node_to, Peer &peer,
                                    std::chrono::microseconds now) {
    if (m_connman.ShouldRunInactivityChecks(
            node_to, std::chrono::duration_cast<std::chrono::seconds>(now)) &&
        peer.m_ping_nonce_sent &&
        now > peer.m_ping_start.load() + TIMEOUT_INTERVAL) {
        // The ping timeout is using mocktime. To disable the check during
        // testing, increase -peertimeout.
        LogDebug(BCLog::NET, "ping timeout: %fs peer=%d\n",
                 0.000001 * count_microseconds(now - peer.m_ping_start.load()),
                 peer.m_id);
        node_to.fDisconnect = true;
        return;
    }

    bool pingSend = false;

    if (peer.m_ping_queued) {
        // RPC ping request by user
        pingSend = true;
    }

    if (peer.m_ping_nonce_sent == 0 &&
        now > peer.m_ping_start.load() + PING_INTERVAL) {
        // Ping automatically sent as a latency probe & keepalive.
        pingSend = true;
    }

    if (pingSend) {
        uint64_t nonce;
        do {
            nonce = FastRandomContext().rand64();
        } while (nonce == 0);
        peer.m_ping_queued = false;
        peer.m_ping_start = now;
        if (node_to.GetCommonVersion() > BIP0031_VERSION) {
            peer.m_ping_nonce_sent = nonce;
            MakeAndPushMessage(node_to, NetMsgType::PING, nonce);
        } else {
            // Peer is too old to support ping command with nonce, pong will
            // never arrive.
            peer.m_ping_nonce_sent = 0;
            MakeAndPushMessage(node_to, NetMsgType::PING);
        }
    }
}

void PeerManagerImpl::MaybeSendAddr(CNode &node, Peer &peer,
                                    std::chrono::microseconds current_time) {
    // Nothing to do for non-address-relay peers
    if (!peer.m_addr_relay_enabled) {
        return;
    }

    LOCK(peer.m_addr_send_times_mutex);
    if (fListen && !m_chainman.IsInitialBlockDownload() &&
        peer.m_next_local_addr_send < current_time) {
        // If we've sent before, clear the bloom filter for the peer, so
        // that our self-announcement will actually go out. This might
        // be unnecessary if the bloom filter has already rolled over
        // since our last self-announcement, but there is only a small
        // bandwidth cost that we can incur by doing this (which happens
        // once a day on average).
        if (peer.m_next_local_addr_send != 0us) {
            peer.m_addr_known->reset();
        }
        if (std::optional<CService> local_service = GetLocalAddrForPeer(node)) {
            CAddress local_addr{*local_service, peer.m_our_services,
                                Now<NodeSeconds>()};
            PushAddress(peer, local_addr);
        }
        peer.m_next_local_addr_send =
            current_time +
            m_rng.rand_exp_duration(AVG_LOCAL_ADDRESS_BROADCAST_INTERVAL);
    }

    // We sent an `addr` message to this peer recently. Nothing more to do.
    if (current_time <= peer.m_next_addr_send) {
        return;
    }

    peer.m_next_addr_send =
        current_time + m_rng.rand_exp_duration(AVG_ADDRESS_BROADCAST_INTERVAL);

    const size_t max_addr_to_send = m_opts.max_addr_to_send;
    if (!Assume(peer.m_addrs_to_send.size() <= max_addr_to_send)) {
        // Should be impossible since we always check size before adding to
        // m_addrs_to_send. Recover by trimming the vector.
        peer.m_addrs_to_send.resize(max_addr_to_send);
    }

    // Remove addr records that the peer already knows about, and add new
    // addrs to the m_addr_known filter on the same pass.
    auto addr_already_known =
        [&peer](const CAddress &addr)
            EXCLUSIVE_LOCKS_REQUIRED(g_msgproc_mutex) {
                bool ret = peer.m_addr_known->contains(addr.GetKey());
                if (!ret) {
                    peer.m_addr_known->insert(addr.GetKey());
                }
                return ret;
            };
    peer.m_addrs_to_send.erase(std::remove_if(peer.m_addrs_to_send.begin(),
                                              peer.m_addrs_to_send.end(),
                                              addr_already_known),
                               peer.m_addrs_to_send.end());

    // No addr messages to send
    if (peer.m_addrs_to_send.empty()) {
        return;
    }

    const char *msg_type;
    CNetAddr::Encoding ser_enc;
    if (peer.m_wants_addrv2) {
        msg_type = NetMsgType::ADDRV2;
        ser_enc = CNetAddr::Encoding::V2;
    } else {
        msg_type = NetMsgType::ADDR;
        ser_enc = CNetAddr::Encoding::V1;
    }
    MakeAndPushMessage(
        node, msg_type,
        WithParams(CAddress::SerParams{{ser_enc}, CAddress::Format::Network},
                   peer.m_addrs_to_send));
    peer.m_addrs_to_send.clear();

    // we only send the big addr message once
    if (peer.m_addrs_to_send.capacity() > 40) {
        peer.m_addrs_to_send.shrink_to_fit();
    }
}

void PeerManagerImpl::MaybeSendSendHeaders(CNode &node, Peer &peer) {
    // Delay sending SENDHEADERS (BIP 130) until we're done with an
    // initial-headers-sync with this peer. Receiving headers announcements for
    // new blocks while trying to sync their headers chain is problematic,
    // because of the state tracking done.
    if (!peer.m_sent_sendheaders &&
        node.GetCommonVersion() >= SENDHEADERS_VERSION) {
        LOCK(cs_main);
        CNodeState &state = *State(node.GetId());
        if (state.pindexBestKnownBlock != nullptr &&
            state.pindexBestKnownBlock->nChainWork >
                m_chainman.MinimumChainWork()) {
            // Tell our peer we prefer to receive headers rather than inv's
            // We send this to non-NODE NETWORK peers as well, because even
            // non-NODE NETWORK peers can announce blocks (such as pruning
            // nodes)
            MakeAndPushMessage(node, NetMsgType::SENDHEADERS);
            peer.m_sent_sendheaders = true;
        }
    }
}

void PeerManagerImpl::MaybeSendFeefilter(
    CNode &pto, Peer &peer, std::chrono::microseconds current_time) {
    if (m_opts.ignore_incoming_txs) {
        return;
    }
    if (pto.GetCommonVersion() < FEEFILTER_VERSION) {
        return;
    }
    // peers with the forcerelay permission should not filter txs to us
    if (pto.HasPermission(NetPermissionFlags::ForceRelay)) {
        return;
    }
    // Don't send feefilter messages to outbound block-relay-only peers since
    // they should never announce transactions to us, regardless of feefilter
    // state.
    if (pto.IsBlockOnlyConn()) {
        return;
    }

    Amount currentFilter = m_mempool.GetMinFee().GetFeePerK();

    if (m_chainman.IsInitialBlockDownload()) {
        // Received tx-inv messages are discarded when the active
        // chainstate is in IBD, so tell the peer to not send them.
        currentFilter = MAX_MONEY;
    } else {
        static const Amount MAX_FILTER{m_fee_filter_rounder.round(MAX_MONEY)};
        if (peer.m_fee_filter_sent == MAX_FILTER) {
            // Send the current filter if we sent MAX_FILTER previously
            // and made it out of IBD.
            peer.m_next_send_feefilter = 0us;
        }
    }
    if (current_time > peer.m_next_send_feefilter) {
        Amount filterToSend = m_fee_filter_rounder.round(currentFilter);
        // We always have a fee filter of at least the min relay fee
        filterToSend = std::max(
            filterToSend, m_mempool.m_opts.min_relay_feerate.GetFeePerK());
        if (filterToSend != peer.m_fee_filter_sent) {
            MakeAndPushMessage(pto, NetMsgType::FEEFILTER, filterToSend);
            peer.m_fee_filter_sent = filterToSend;
        }
        peer.m_next_send_feefilter =
            current_time +
            m_rng.rand_exp_duration(AVG_FEEFILTER_BROADCAST_INTERVAL);
    }
    // If the fee filter has changed substantially and it's still more than
    // MAX_FEEFILTER_CHANGE_DELAY until scheduled broadcast, then move the
    // broadcast to within MAX_FEEFILTER_CHANGE_DELAY.
    else if (current_time + MAX_FEEFILTER_CHANGE_DELAY <
                 peer.m_next_send_feefilter &&
             (currentFilter < 3 * peer.m_fee_filter_sent / 4 ||
              currentFilter > 4 * peer.m_fee_filter_sent / 3)) {
        peer.m_next_send_feefilter =
            current_time +
            FastRandomContext().randrange<std::chrono::microseconds>(
                MAX_FEEFILTER_CHANGE_DELAY);
    }
}

bool PeerManagerImpl::RejectIncomingTxs(const CNode &peer) const {
    // block-relay-only peers may never send txs to us
    if (peer.IsBlockOnlyConn()) {
        return true;
    }
    if (peer.IsFeelerConn()) {
        return true;
    }
    // In -blocksonly mode, peers need the 'relay' permission to send txs to us
    if (m_opts.ignore_incoming_txs &&
        !peer.HasPermission(NetPermissionFlags::Relay)) {
        return true;
    }
    return false;
}

bool PeerManagerImpl::SetupAddressRelay(const CNode &node, Peer &peer) {
    // We don't participate in addr relay with outbound block-relay-only
    // connections to prevent providing adversaries with the additional
    // information of addr traffic to infer the link.
    if (node.IsBlockOnlyConn()) {
        return false;
    }

    if (!peer.m_addr_relay_enabled.exchange(true)) {
        // During version message processing (non-block-relay-only outbound
        // peers) or on first addr-related message we have received (inbound
        // peers), initialize m_addr_known.
        peer.m_addr_known = std::make_unique<CRollingBloomFilter>(5000, 0.001);
    }

    return true;
}

bool PeerManagerImpl::SendMessages(const Config &config, CNode *pto) {
    AssertLockHeld(g_msgproc_mutex);

    PeerRef peer = GetPeerRef(pto->GetId());
    if (!peer) {
        return false;
    }
    const Consensus::Params &consensusParams = m_chainparams.GetConsensus();

    // We must call MaybeDiscourageAndDisconnect first, to ensure that we'll
    // disconnect misbehaving peers even before the version handshake is
    // complete.
    if (MaybeDiscourageAndDisconnect(*pto, *peer)) {
        return true;
    }

    // Don't send anything until the version handshake is complete
    if (!pto->fSuccessfullyConnected || pto->fDisconnect) {
        return true;
    }

    MaybeSendSnowstormState(*pto, *peer);

    // At each relay tick, the first peer to get here moves the relay queue
    // into the chosen peers' inventory, so all peers send at this tick.
    MaybeDrainRelayQueue();
    if (!m_chainman.IsInitialBlockDownload()) {
        const auto *snowstorm{node::GetSnowstorm()};
        // Capability alone does not imply that the peer is running
        // Snowstorm. Keep catch-up offers until both ends report exclusive
        // Snowstorm, and let existing exchanges finish across mode changes.
        const bool both_exclusive{snowstorm && snowstorm->ReconcilesExclusively() &&
                                  (peer->m_txrelay_features & txrelay::TXRELAY_SNOWSTORM) &&
                                  peer->m_snowstorm_peer_ready && peer->m_snowstorm_peer_exclusive};
        if (const auto next{m_full_recon.Tick(*pto, RelayTickNow(), !both_exclusive)}) {
            auto deadline{m_full_recon_wake.load(std::memory_order_relaxed)};
            while (next->count() < deadline &&
                   !m_full_recon_wake.compare_exchange_weak(
                       deadline, next->count(), std::memory_order_relaxed)) {}
        }
    }
    MaybeReconcile();

    const auto current_time{GetTime<std::chrono::microseconds>()};
    m_v2_protocol_handler.CheckFastSyncTimeouts(pto->GetId(), current_time);

    if (pto->IsAddrFetchConn() &&
        current_time - pto->m_connected > 10 * AVG_ADDRESS_BROADCAST_INTERVAL) {
        LogDebug(BCLog::NET,
                 "addrfetch connection timeout; disconnecting peer=%d\n",
                 pto->GetId());
        pto->fDisconnect = true;
        return true;
    }

    MaybeSendPing(*pto, *peer, current_time);

    // MaybeSendPing may have marked peer for disconnection
    if (pto->fDisconnect) {
        return true;
    }

    bool sync_blocks_and_headers_from_peer = false;

    MaybeSendAddr(*pto, *peer, current_time);

    MaybeSendSendHeaders(*pto, *peer);

    const bool has_headers_to_relay =
        WITH_LOCK(peer->m_block_inv_mutex,
                  return !peer->m_blocks_for_headers_relay.empty());
    const bool need_initial_sync =
        !peer->m_sync_started.load(std::memory_order_relaxed) &&
        CanServeBlocks(*peer);
    // Every V2 peer soon has a known block, so asking only whether it has one
    // would take cs_main on every pass for every peer. Only a new one needs it.
    const auto v2_known_block{
        m_v2_protocol_handler.GetLastPeerKnownBlock(pto->GetId())};
    const bool has_new_v2_known_block{
        v2_known_block.has_value() &&
        *v2_known_block != peer->m_last_v2_known_block};
    const bool has_sealed_header_gap{
        m_v2_protocol_handler.PeerHasSealedHeaderGap(pto->GetId())};
    if (need_initial_sync || has_headers_to_relay ||
        m_chainman.IsInitialBlockDownload() || has_new_v2_known_block ||
        has_sealed_header_gap) {
        LOCK(cs_main);

        CNodeState &state = *State(pto->GetId());

        // Start block sync
        if (m_chainman.m_best_header == nullptr) {
            m_chainman.m_best_header = m_chainman.ActiveChain().Tip();
        }

        if (has_sealed_header_gap && CanServeBlocks(*peer) &&
            MaybeSendGetHeaders(*pto, GetLocator(m_chainman.m_best_header),
                                *peer)) {
            m_v2_protocol_handler.ClearSealedHeaderGap(pto->GetId());
        }

        // Determine whether we might try initial headers sync or parallel
        // block download from this peer -- this mostly affects behavior while
        // in IBD (once out of IBD, we sync from all peers).
        if (state.fPreferredDownload) {
            sync_blocks_and_headers_from_peer = true;
        } else if (CanServeBlocks(*peer) && !pto->IsAddrFetchConn()) {
            // Typically this is an inbound peer. If we don't have any outbound
            // peers, or if we aren't downloading any blocks from such peers,
            // then allow block downloads from this peer, too.
            // We prefer downloading blocks from outbound peers to avoid
            // putting undue load on (say) some home user who is just making
            // outbound connections to the network, but if our only source of
            // the latest blocks is from an inbound peer, we have to be sure to
            // eventually download it (and not just wait indefinitely for an
            // outbound peer to have it).
            if (m_num_preferred_download_peers == 0 ||
                mapBlocksInFlight.empty()) {
                sync_blocks_and_headers_from_peer = true;
            }
        }

        if (!state.fSyncStarted && CanServeBlocks(*peer) &&
            !m_chainman.m_blockman.LoadingBlocks()) {
            // Only actively request headers from a single peer, unless we're
            // close to today.
            if ((nSyncStarted == 0 && sync_blocks_and_headers_from_peer) ||
                m_chainman.m_best_header->Time() > GetAdjustedTime() - 24h) {
                const CBlockIndex *pindexStart = m_chainman.m_best_header;
                /**
                 * If possible, start at the block preceding the currently best
                 * known header. This ensures that we always get a non-empty
                 * list of headers back as long as the peer is up-to-date. With
                 * a non-empty response, we can initialise the peer's known best
                 * block. This wouldn't be possible if we requested starting at
                 * m_best_header and got back an empty response.
                 */
                if (pindexStart->pprev) {
                    pindexStart = pindexStart->pprev;
                }
                if (MaybeSendGetHeaders(*pto, GetLocator(pindexStart), *peer)) {
                    LogDebug(
                        BCLog::NET,
                        "initial getheaders (%d) to peer=%d (startheight:%d)\n",
                        pindexStart->nHeight, pto->GetId(),
                        peer->m_starting_height);

                    state.fSyncStarted = true;
                    peer->m_sync_started.store(true, std::memory_order_relaxed);
                    peer->m_headers_sync_timeout =
                        current_time + HEADERS_DOWNLOAD_TIMEOUT_BASE +
                        (
                            // Convert HEADERS_DOWNLOAD_TIMEOUT_PER_HEADER to
                            // microseconds before scaling to maintain precision
                            std::chrono::microseconds{
                                HEADERS_DOWNLOAD_TIMEOUT_PER_HEADER} *
                            Ticks<std::chrono::seconds>(
                                GetAdjustedTime() -
                                m_chainman.m_best_header->Time()) /
                            consensusParams.nPowTargetSpacing);
                    nSyncStarted++;
                }
            } else {
                peer->m_sync_started.store(state.fSyncStarted,
                                           std::memory_order_relaxed);
            }
        } else {
            peer->m_sync_started.store(state.fSyncStarted,
                                       std::memory_order_relaxed);
        }

        //
        // Try sending block announcements via headers
        //
        {
            // If we have less than MAX_BLOCKS_TO_ANNOUNCE in our list of block
            // hashes we're relaying, and our peer wants headers announcements,
            // then find the first header not yet known to our peer but would
            // connect, and send. If no header would connect, or if we have too
            // many blocks, or if the peer doesn't want headers, just add all to
            // the inv queue.
            LOCK(peer->m_block_inv_mutex);
            std::vector<CBlockHeader> vHeaders;
            const bool is_hb_sealed_peer =
                gArgs.GetBoolArg("-highbandwidthtx", false) &&
                m_v2_protocol_handler.IsHighBandwidthShortTxPeer(pto->GetId());
            bool fRevertToInv =
                ((!peer->m_prefers_headers &&
                  (!(state.m_requested_hb_cmpctblocks || is_hb_sealed_peer) ||
                   peer->m_blocks_for_headers_relay.size() > 1)) ||
                 peer->m_blocks_for_headers_relay.size() >
                     MAX_BLOCKS_TO_ANNOUNCE);
            // last header queued for delivery
            const CBlockIndex *pBestIndex = nullptr;
            // ensure pindexBestKnownBlock is up-to-date
            if (auto known_hash =
                    m_v2_protocol_handler.GetLastPeerKnownBlock(pto->GetId())) {
                UpdateBlockAvailability(pto->GetId(), *known_hash);
                peer->m_last_v2_known_block = *known_hash;
            }
            ProcessBlockAvailability(pto->GetId());

            if (!fRevertToInv) {
                bool fFoundStartingHeader = false;
                // Try to find first header that our peer doesn't have, and then
                // send all headers past that one. If we come across an headers
                // that aren't on m_chainman.ActiveChain(), give up.
                for (const BlockHash &hash : peer->m_blocks_for_headers_relay) {
                    const CBlockIndex *pindex =
                        m_chainman.m_blockman.LookupBlockIndex(hash);
                    assert(pindex);
                    if (m_chainman.ActiveChain()[pindex->nHeight] != pindex) {
                        // Bail out if we reorged away from this block
                        fRevertToInv = true;
                        break;
                    }
                    if (pBestIndex != nullptr && pindex->pprev != pBestIndex) {
                        // This means that the list of blocks to announce don't
                        // connect to each other. This shouldn't really be
                        // possible to hit during regular operation (because
                        // reorgs should take us to a chain that has some block
                        // not on the prior chain, which should be caught by the
                        // prior check), but one way this could happen is by
                        // using invalidateblock / reconsiderblock repeatedly on
                        // the tip, causing it to be added multiple times to
                        // m_blocks_for_headers_relay. Robustly deal with this
                        // rare situation by reverting to an inv.
                        fRevertToInv = true;
                        break;
                    }
                    pBestIndex = pindex;
                    if (fFoundStartingHeader) {
                        // add this to the headers message
                        vHeaders.push_back(pindex->GetBlockHeader());
                    } else if (PeerHasHeader(&state, pindex)) {
                        // Keep looking for the first new block.
                        continue;
                    } else if (pindex->pprev == nullptr ||
                               PeerHasHeader(&state, pindex->pprev) ||
                               (is_hb_sealed_peer &&
                                pindex->pprev->pprev == nullptr)) {
                        // Peer doesn't have this header but they do have the
                        // prior one (or the prior one is genesis).
                        fFoundStartingHeader = true;
                        vHeaders.push_back(pindex->GetBlockHeader());
                    } else {
                        // Peer doesn't have this header or the prior one --
                        // nothing will connect, so bail out.
                        fRevertToInv = true;
                        break;
                    }
                }
            }
            if (!fRevertToInv && !vHeaders.empty()) {
                if (vHeaders.size() == 1 && is_hb_sealed_peer &&
                    vHeaders.front().nHeaderVersion ==
                        lotus::v2::kHeaderVersion) {
                    std::optional<CSerializedNetMsg> cached_sealed_msg;
                    {
                        LOCK(m_most_recent_block_mutex);
                        if (m_most_recent_block_hash ==
                                pBestIndex->GetBlockHash() &&
                            m_most_recent_block &&
                            !m_most_recent_block->vtx.empty()) {
                            cached_sealed_msg = NetMsg::Make(
                                NetMsgType::SEALEDHEADER,
                                SealedHeader(*m_most_recent_block));
                        }
                    }
                    if (!cached_sealed_msg.has_value()) {
                        CBlock block;
                        if (m_chainman.m_blockman.ReadBlock(block,
                                                            *pBestIndex) &&
                            !block.vtx.empty()) {
                            cached_sealed_msg =
                                NetMsg::Make(NetMsgType::SEALEDHEADER,
                                             SealedHeader(block));
                        }
                    }
                    if (cached_sealed_msg.has_value()) {
                        LogDebug(BCLog::NET,
                                 "%s sending sealedheader %s to peer=%d\n",
                                 __func__,
                                 vHeaders.front().GetHash().ToString(),
                                 pto->GetId());
                        PushMessage(*pto,
                                    std::move(cached_sealed_msg.value()));
                        state.pindexBestHeaderSent = pBestIndex;
                    } else if (peer->m_prefers_headers) {
                        MakeAndPushMessage(*pto, NetMsgType::HEADERS, vHeaders);
                        state.pindexBestHeaderSent = pBestIndex;
                    } else {
                        fRevertToInv = true;
                    }
                } else if (vHeaders.size() == 1 &&
                           state.m_requested_hb_cmpctblocks) {
                    // We only send up to 1 block as header-and-ids, as
                    // otherwise probably means we're doing an initial-ish-sync
                    // or they're slow.
                    LogDebug(BCLog::NET,
                             "%s sending header-and-ids %s to peer=%d\n",
                             __func__, vHeaders.front().GetHash().ToString(),
                             pto->GetId());

                    std::optional<CSerializedNetMsg> cached_cmpctblock_msg;
                    {
                        LOCK(m_most_recent_block_mutex);
                        if (m_most_recent_block_hash ==
                            pBestIndex->GetBlockHash()) {
                            cached_cmpctblock_msg =
                                NetMsg::Make(NetMsgType::CMPCTBLOCK,
                                             *m_most_recent_compact_block);
                        }
                    }
                    if (cached_cmpctblock_msg.has_value()) {
                        PushMessage(*pto,
                                    std::move(cached_cmpctblock_msg.value()));
                    } else {
                        CBlock block;
                        const bool ret{m_chainman.m_blockman.ReadBlock(
                            block, *pBestIndex)};
                        assert(ret);
                        CBlockHeaderAndShortTxIDs cmpctblock(
                            block, FastRandomContext().rand64());
                        MakeAndPushMessage(*pto, NetMsgType::CMPCTBLOCK,
                                           cmpctblock);
                    }
                    state.pindexBestHeaderSent = pBestIndex;
                } else if (peer->m_prefers_headers) {
                    if (vHeaders.size() > 1) {
                        LogDebug(BCLog::NET,
                                 "%s: %u headers, range (%s, %s), to peer=%d\n",
                                 __func__, vHeaders.size(),
                                 vHeaders.front().GetHash().ToString(),
                                 vHeaders.back().GetHash().ToString(),
                                 pto->GetId());
                    } else {
                        LogDebug(BCLog::NET,
                                 "%s: sending header %s to peer=%d\n", __func__,
                                 vHeaders.front().GetHash().ToString(),
                                 pto->GetId());
                    }
                    MakeAndPushMessage(*pto, NetMsgType::HEADERS, vHeaders);
                    state.pindexBestHeaderSent = pBestIndex;
                } else {
                    fRevertToInv = true;
                }
            }
            if (fRevertToInv) {
                // If falling back to using an inv, just try to inv the tip. The
                // last entry in m_blocks_for_headers_relay was our tip at some
                // point in the past.
                if (!peer->m_blocks_for_headers_relay.empty()) {
                    const BlockHash &hashToAnnounce =
                        peer->m_blocks_for_headers_relay.back();
                    const CBlockIndex *pindex =
                        m_chainman.m_blockman.LookupBlockIndex(hashToAnnounce);
                    assert(pindex);

                    // Warn if we're announcing a block that is not on the main
                    // chain. This should be very rare and could be optimized
                    // out. Just log for now.
                    if (m_chainman.ActiveChain()[pindex->nHeight] != pindex) {
                        LogDebug(
                            BCLog::NET,
                            "Announcing block %s not on main chain (tip=%s)\n",
                            hashToAnnounce.ToString(),
                            m_chainman.ActiveChain()
                                .Tip()
                                ->GetBlockHash()
                                .ToString());
                    }

                    // If the peer's chain has this block, don't inv it back.
                    if (!PeerHasHeader(&state, pindex)) {
                        peer->m_blocks_for_inv_relay.push_back(hashToAnnounce);
                        LogDebug(BCLog::NET,
                                 "%s: sending inv peer=%d hash=%s\n", __func__,
                                 pto->GetId(), hashToAnnounce.ToString());
                    }
                }
            }
            peer->m_blocks_for_headers_relay.clear();
        }
    } // release cs_main

    //
    // Message: inventory
    //
    std::vector<CInv> vInv;
    std::vector<CTransactionRef> vShortTxBatch;
    auto addInvAndMaybeFlush = [&](uint32_t type, const uint256 &hash) {
        vInv.emplace_back(type, hash);
        if (vInv.size() == MAX_INV_SZ) {
            MakeAndPushMessage(*pto, NetMsgType::INV, std::move(vInv));
            vInv.clear();
        }
    };

    {
        RefreshRelayInventoryAdmissions();

        {
            LOCK(peer->m_block_inv_mutex);

            vInv.reserve(peer->m_blocks_for_inv_relay.size());

            // Add blocks
            for (const BlockHash &hash : peer->m_blocks_for_inv_relay) {
                addInvAndMaybeFlush(MSG_BLOCK, hash);
            }
            peer->m_blocks_for_inv_relay.clear();
        }

        // Poisson timer for proof announcements (transactions use the
        // fixed relay tick below).
        auto computeNextInvSendTime =
            [&](std::chrono::microseconds &next)
                EXCLUSIVE_LOCKS_REQUIRED(g_msgproc_mutex) -> bool {
            bool fSendTrickle = pto->HasPermission(NetPermissionFlags::NoBan);

            if (next < current_time) {
                fSendTrickle = true;
                if (pto->IsInboundConn()) {
                    next = NextInvToInbounds(
                        current_time, INBOUND_INVENTORY_BROADCAST_INTERVAL);
                } else {
                    next = current_time +
                           m_rng.rand_exp_duration(
                               OUTBOUND_INVENTORY_BROADCAST_INTERVAL);
                }
            }

            return fSendTrickle;
        };

        // Add proofs to inventory
        if (peer->m_proof_relay != nullptr) {
            LOCK(peer->m_proof_relay->m_proof_inventory_mutex);

            if (computeNextInvSendTime(
                    peer->m_proof_relay->m_next_inv_send_time)) {
                auto it =
                    peer->m_proof_relay->m_proof_inventory_to_send.begin();
                while (it !=
                       peer->m_proof_relay->m_proof_inventory_to_send.end()) {
                    const avalanche::ProofId proofid = *it;

                    it = peer->m_proof_relay->m_proof_inventory_to_send.erase(
                        it);

                    if (peer->m_proof_relay->m_proof_inventory_known_filter
                            .contains(proofid)) {
                        continue;
                    }

                    peer->m_proof_relay->m_proof_inventory_known_filter.insert(
                        proofid);
                    addInvAndMaybeFlush(MSG_AVA_PROOF, proofid);
                    peer->m_proof_relay->AddRecentlyAnnouncedProof(proofid);
                }
            }
        }

        if (auto tx_relay = peer->GetTxRelay()) {
            LOCK(tx_relay->m_tx_inventory_mutex);
            const bool disable_shorttx_for_test =
                Params().GetChainType() == ChainType::REGTEST &&
                gArgs.GetBoolArg("-testdisablehighbandwidthshorttx", false);
            // Unsolicited bodies (shorttx pushes of 16 or more) only with
            // -txrelaypushhb: in simulation they save ~0.1 s per hop and
            // cost a duplicate body most of the time.
            const bool high_bandwidth_peer =
                m_opts.txrelay_push_hb && !disable_shorttx_for_test &&
                !pto->IsBlockOnlyConn() &&
                (peer->m_txrelay_features & txrelay::TXRELAY_HIGH_BANDWIDTH);
            // Every peer announces transactions on the same fixed relay
            // tick (-txrelaytick) of the monotonic clock; there is no
            // random per-peer delay.
            const auto tick_now{RelayTickNow()};
            if (!tx_relay->m_relay_ready) {
                // First send after the handshake: from now on transactions
                // may be queued for this peer (see RelayTransaction).
                tx_relay->m_relay_ready = true;
                ++m_relay_peers_ready;
                tx_relay->m_next_tx_tick =
                    NextRelayTick(tick_now, m_opts.txrelay_tick);
            }
            const bool fSendTrickle = tick_now >= tx_relay->m_next_tx_tick;
            if (fSendTrickle) {
                tx_relay->m_next_tx_tick =
                    NextRelayTick(tick_now, m_opts.txrelay_tick);
            }

            // Time to send but the peer has requested we not relay
            // transactions.
            if (fSendTrickle) {
                LOCK(tx_relay->m_bloom_filter_mutex);
                if (!tx_relay->m_relay_txs) {
                    tx_relay->m_tx_inventory_to_send.Clear();
                }
            }

            // Respond to BIP35 mempool requests
            if (fSendTrickle && tx_relay->m_send_mempool) {
                auto vtxinfo = m_mempool.infoAll();

                // Ensure we'll respond to GETDATA requests for anything we're
                // about to announce
                tx_relay->m_last_inv_sequence =
                    WITH_LOCK(m_mempool.cs, return m_mempool.GetSequence());

                tx_relay->m_send_mempool = false;
                const CFeeRate filterrate{
                    tx_relay->m_fee_filter_received.load()};

                LOCK(tx_relay->m_bloom_filter_mutex);

                for (const auto &txinfo : vtxinfo) {
                    const TxId &txid = txinfo.tx->GetId();
                    tx_relay->m_tx_inventory_to_send.Erase(txid);
                    // Don't send transactions that peers will not put into
                    // their mempool
                    if (txinfo.fee < filterrate.GetFee(txinfo.vsize)) {
                        continue;
                    }
                    if (tx_relay->m_bloom_filter &&
                        !tx_relay->m_bloom_filter->IsRelevantAndUpdate(
                            *txinfo.tx)) {
                        continue;
                    }
                    tx_relay->m_tx_inventory_known_filter.insert(txid);
                    addInvAndMaybeFlush(MSG_TX, txid);
                }
            }

            // Determine transactions to relay
            if (fSendTrickle) {
                const CFeeRate filterrate{
                    tx_relay->m_fee_filter_received.load()};
                const size_t tick_budget{TxRelayTickBudget()};
                size_t nRelayedTransactions = 0;
                std::vector<std::pair<TxId, CTransactionRef>> vRelayTxs;
                vRelayTxs.reserve(std::min(
                    tx_relay->m_tx_inventory_to_send.Size(), tick_budget));
                LOCK(tx_relay->m_bloom_filter_mutex);
                while (!tx_relay->m_tx_inventory_to_send.Empty() &&
                       nRelayedTransactions < tick_budget) {
                    // Read only a bounded top prefix, not the whole backlog.
                    // Previously selected refs + this chunk's refs <= the
                    // original successful-send budget, even on filtered runs.
                    constexpr size_t MAX_SELECTION_CHUNK = 256;
                    const auto prefix =
                        tx_relay->m_tx_inventory_to_send.PeekPrefix(std::min(
                            MAX_SELECTION_CHUNK,
                            tick_budget - nRelayedTransactions));
                    struct Prepared {
                        std::optional<uint64_t> entry_id;
                        CTransactionRef tx;
                        Amount fee;
                        size_t vsize{0};
                        bool present{false};
                    };
                    std::vector<Prepared> prepared(prefix.size());
                    ++m_relay_inventory_work.selection_chunks;
                    // Without a bloom filter or body push only the rank and
                    // fee matter, and those were recorded when the rank was
                    // looked up. They still hold if nothing has been removed
                    // from the mempool since then.
                    const bool need_tx_ref =
                        high_bandwidth_peer ||
                        static_cast<bool>(tx_relay->m_bloom_filter);
                    const uint64_t removal_seq{m_mempool.GetRemovalSequence()};
                    {
                        RCULock lock;
                        for (size_t i = 0; i < prefix.size(); ++i) {
                            const auto &facts = prefix[i].facts;
                            if (!need_tx_ref && prefix[i].entry_id &&
                                facts.vsize > 0 &&
                                facts.removal_seq == removal_seq) {
                                prepared[i].entry_id = prefix[i].entry_id;
                                prepared[i].fee = facts.fee;
                                prepared[i].vsize = facts.vsize;
                                prepared[i].present = true;
                                continue;
                            }
                            ++m_relay_inventory_work.authoritative_lookups;
                            m_mempool.withEntry(
                                prefix[i].txid,
                                [&](const CTxMemPoolEntry &entry) {
                                    prepared[i].entry_id = entry.GetEntryId();
                                    if (need_tx_ref) {
                                        prepared[i].tx = entry.GetSharedTx();
                                    }
                                    prepared[i].fee = entry.GetFee();
                                    prepared[i].vsize = entry.GetTxSize();
                                    prepared[i].present = true;
                                });
                        }
                    }
                    bool changed = false;
                    for (size_t i = 0; i < prefix.size(); ++i) {
                        if (prepared[i].entry_id != prefix[i].entry_id) {
                            tx_relay->m_tx_inventory_to_send.SetRank(
                                prefix[i].txid, prepared[i].entry_id,
                                {prepared[i].fee,
                                 static_cast<uint32_t>(prepared[i].vsize),
                                 removal_seq});
                            changed = true;
                        }
                    }
                    if (changed) {
                        // Removed entries now sort after all live entries;
                        // re-admissions use their current incarnation rank.
                        // Discard speculative refs before retrying selection.
                        continue;
                    }
                    for (size_t i = 0; i < prefix.size(); ++i) {
                        const TxId &txid = prefix[i].txid;
                        const auto first = tx_relay->m_tx_inventory_to_send.Pop();
                        assert(first && first->txid == txid);
                        // Erase before filters, exactly like the old full-pass
                        // selection. Only emitted transactions consume budget.
                        if (tx_relay->m_tx_inventory_known_filter.contains(txid) &&
                            tx_relay->m_avalanche_stalled_txids.count(txid) == 0) {
                            continue;
                        }
                        auto &txinfo = prepared[i];
                        if (!txinfo.present) continue;
                        if (txinfo.fee < filterrate.GetFee(txinfo.vsize)) {
                            continue;
                        }
                        if (tx_relay->m_bloom_filter &&
                            !tx_relay->m_bloom_filter->IsRelevantAndUpdate(
                                *txinfo.tx)) {
                            continue;
                        }
                        vRelayTxs.emplace_back(txid, std::move(txinfo.tx));
                        ++nRelayedTransactions;
                        tx_relay->m_tx_inventory_known_filter.insert(txid);
                        tx_relay->m_avalanche_stalled_txids.erase(txid);
                    }
                }

                if (high_bandwidth_peer && vRelayTxs.size() >= 16) {
                    vShortTxBatch.reserve(vRelayTxs.size());
                    for (auto &entry : vRelayTxs) {
                        vShortTxBatch.push_back(std::move(entry.second));
                    }
                } else if (const auto epoch{m_txrelay_index.Current()};
                           epoch && (peer->m_txrelay_features &
                                     txrelay::TXRELAY_INVSHORT)) {
                    // 8-byte short ids instead of 36-byte INV entries
                    std::vector<uint64_t> short_ids;
                    short_ids.reserve(
                        std::min<size_t>(vRelayTxs.size(), MAX_INV_SZ));
                    for (const auto &entry : vRelayTxs) {
                        short_ids.push_back(
                            ShortIdFor(*peer, entry.first, *epoch));
                        if (short_ids.size() == MAX_INV_SZ) {
                            MakeAndPushMessage(*pto, NetMsgType::INVSHORT,
                                               epoch->epoch_id, short_ids);
                            short_ids.clear();
                        }
                    }
                    if (!short_ids.empty()) {
                        MakeAndPushMessage(*pto, NetMsgType::INVSHORT,
                                           epoch->epoch_id, short_ids);
                    }
                    if (auto *m{node::GetNodeMetrics()}) {
                        m->txrelay_announce_sent.Add(
                            size_t(node::TxRelayKind::SHORT), vRelayTxs.size());
                    }
                } else {
                    for (const auto &entry : vRelayTxs) {
                        addInvAndMaybeFlush(MSG_TX, entry.first);
                    }
                    if (auto *m{node::GetNodeMetrics()}) {
                        m->txrelay_announce_sent.Add(
                            size_t(node::TxRelayKind::FULL), vRelayTxs.size());
                    }
                }

                // Ensure we'll respond to GETDATA requests for anything we've
                // just announced
                LOCK(m_mempool.cs);
                tx_relay->m_last_inv_sequence = m_mempool.GetSequence();
            }
            if (!tx_relay->m_tx_inventory_to_send.Empty()) {
                // Left over (rate cap, or not yet this peer's tick): come
                // back at the next tick.
                m_txrelay_wake.store(true, std::memory_order_relaxed);
            }
        }
    }

    if (!vShortTxBatch.empty()) {
        for (size_t offset = 0; offset < vShortTxBatch.size();
             offset += lotus::v2::net::ShortTxResponse::MAX_TXS) {
            const size_t chunk_end = std::min(
                offset + lotus::v2::net::ShortTxResponse::MAX_TXS,
                vShortTxBatch.size());
            lotus::v2::net::ShortTxResponse resp;
            resp.scope =
                static_cast<uint8_t>(lotus::v2::net::ReconScope::LIVE_MEMPOOL);
            resp.context_id = uint256::ZERO;
            resp.txs.assign(vShortTxBatch.begin() + offset,
                            vShortTxBatch.begin() + chunk_end);
            MakeAndPushMessage(*pto, NetMsgType::SHORTTX, resp);
        }
    }

    if (!vInv.empty()) {
        MakeAndPushMessage(*pto, NetMsgType::INV, vInv);
    }

    std::vector<CInv> vGetData;
    auto check_block_sync = [&]()
        EXCLUSIVE_LOCKS_REQUIRED(cs_main, g_msgproc_mutex) -> bool {
        CNodeState &state = *State(pto->GetId());

        // Detect whether we're stalling
        auto stalling_timeout = m_block_stalling_timeout.load();
        if (state.m_stalling_since.count() &&
            state.m_stalling_since < current_time - stalling_timeout) {
            // Stalling only triggers when the block download window cannot
            // move. During normal steady state, the download window should be
            // much larger than the to-be-downloaded set of blocks, so
            // disconnection should only happen during initial block download.
            LogInfoEvent(
                BCLog::ALL, "peer_block_download_stalled",
                "Peer={peer_id} is stalling block download, disconnecting")
                .Field(BCLog::LogField::PeerId, pto->GetId());
            pto->fDisconnect = true;
            // Increase timeout for the next peer so that we don't disconnect
            // multiple peers if our own bandwidth is insufficient.
            const auto new_timeout =
                std::min(2 * stalling_timeout, BLOCK_STALLING_TIMEOUT_MAX);
            if (stalling_timeout != new_timeout &&
                m_block_stalling_timeout.compare_exchange_strong(
                    stalling_timeout, new_timeout)) {
                LogDebug(
                    BCLog::NET,
                    "Increased stalling timeout temporarily to %d seconds\n",
                    count_seconds(new_timeout));
            }
            return true;
        }
        // In case there is a block that has been in flight from this peer for
        // block_interval * (1 + 0.5 * N) (with N the number of peers from which
        // we're downloading validated blocks), disconnect due to timeout.
        // We compensate for other peers to prevent killing off peers due to our
        // own downstream link being saturated. We only count validated
        // in-flight blocks so peers can't advertise non-existing block hashes
        // to unreasonably increase our timeout.
        if (state.vBlocksInFlight.size() > 0) {
            QueuedBlock &queuedBlock = state.vBlocksInFlight.front();
            int nOtherPeersWithValidatedDownloads =
                m_peers_downloading_from - 1;
            if (current_time >
                state.m_downloading_since +
                    std::chrono::seconds{consensusParams.nPowTargetSpacing} *
                        (BLOCK_DOWNLOAD_TIMEOUT_BASE +
                         BLOCK_DOWNLOAD_TIMEOUT_PER_PEER *
                             nOtherPeersWithValidatedDownloads)) {
                LogInfoEvent(BCLog::ALL, "relay_block_download_timeout",
                             "Timeout downloading block {block_hash} from "
                             "peer={peer_id}, disconnecting")
                    .Field(BCLog::LogField::BlockHash,
                           queuedBlock.pindex->GetBlockHash())
                    .Field(BCLog::LogField::PeerId, pto->GetId());
                pto->fDisconnect = true;
                return true;
            }
        }

        // Check for headers sync timeouts
        if (state.fSyncStarted &&
            peer->m_headers_sync_timeout < std::chrono::microseconds::max()) {
            // Detect whether this is a stalling initial-headers-sync peer
            if (m_chainman.m_best_header->Time() <= GetAdjustedTime() - 24h) {
                if (current_time > peer->m_headers_sync_timeout &&
                    nSyncStarted == 1 &&
                    (m_num_preferred_download_peers -
                         state.fPreferredDownload >=
                     1)) {
                    // Disconnect a peer (without NetPermissionFlags::NoBan
                    // permission) if it is our only sync peer, and we have
                    // others we could be using instead. Note: If all our peers
                    // are inbound, then we won't disconnect our sync peer for
                    // stalling; we have bigger problems if we can't get any
                    // outbound peers.
                    if (!pto->HasPermission(NetPermissionFlags::NoBan)) {
                        LogInfoEvent(
                            BCLog::ALL, "peer_headers_download_timed_out",
                            "Timeout downloading headers from peer={peer_id}, disconnecting")
                            .Field(BCLog::LogField::PeerId, pto->GetId());
                        pto->fDisconnect = true;
                        return true;
                    } else {
                        LogInfoEvent(
                            BCLog::ALL, "peer_noban_headers_download_timed_out",
                            "Timeout downloading headers from noban peer={peer_id}, not disconnecting")
                            .Field(BCLog::LogField::PeerId, pto->GetId());
                        // Reset the headers sync state so that we have a chance
                        // to try downloading from a different peer. Note: this
                        // will also result in at least one more getheaders
                        // message to be sent to this peer (eventually).
                        state.fSyncStarted = false;
                        peer->m_sync_started.store(false,
                                                   std::memory_order_relaxed);
                        nSyncStarted--;
                        peer->m_headers_sync_timeout = 0us;
                    }
                }
            } else {
                // After we've caught up once, reset the timeout so we can't
                // trigger disconnect later.
                peer->m_headers_sync_timeout = std::chrono::microseconds::max();
            }
        }

        // Check that outbound peers have reasonable chains GetTime() is used by
        // this anti-DoS logic so we can test this using mocktime.
        ConsiderEviction(*pto, *peer, GetTime<std::chrono::seconds>());

        //
        // Message: getdata (blocks)
        //
        if (CanServeBlocks(*peer) &&
            ((sync_blocks_and_headers_from_peer && !IsLimitedPeer(*peer)) ||
             !m_chainman.IsInitialBlockDownload()) &&
            state.vBlocksInFlight.size() < MAX_BLOCKS_IN_TRANSIT_PER_PEER) {
            std::vector<const CBlockIndex *> vToDownload;
            NodeId staller = -1;
            auto get_inflight_budget = [&state]() {
                return std::max(
                    0, MAX_BLOCKS_IN_TRANSIT_PER_PEER -
                           static_cast<int>(state.vBlocksInFlight.size()));
            };

            // If a snapshot chainstate is in use, we want to find its next
            // blocks before the background chainstate to prioritize getting to
            // network tip.
            FindNextBlocksToDownload(*peer, get_inflight_budget(), vToDownload,
                                     staller);
            if (m_chainman.BackgroundSyncInProgress() &&
                !IsLimitedPeer(*peer)) {
                // If the background tip is not an ancestor of the snapshot
                // block, we need to start requesting blocks from their last
                // common ancestor.
                const CBlockIndex *from_tip =
                    LastCommonAncestor(m_chainman.GetBackgroundSyncTip(),
                                       m_chainman.GetSnapshotBaseBlock());

                TryDownloadingHistoricalBlocks(
                    *peer, get_inflight_budget(), vToDownload, from_tip,
                    Assert(m_chainman.GetSnapshotBaseBlock()));
            }
            const auto *snowstorm{node::GetSnowstorm()};
            for (const CBlockIndex *pindex : vToDownload) {
                if (snowstorm && snowstorm->IsBlockPending(pindex->GetBlockHash())) {
                    continue;
                }
                vGetData.push_back(CInv(MSG_BLOCK, pindex->GetBlockHash()));
                BlockRequested(config, pto->GetId(), *pindex);
                LogEvent(
                    BCLog::NET, "relay_block_requested",
                    "Requesting block {block_hash} ({height}) peer={peer_id}")
                    .Field(BCLog::LogField::BlockHash, pindex->GetBlockHash())
                    .Field(BCLog::LogField::Height, pindex->nHeight)
                    .Field(BCLog::LogField::PeerId, pto->GetId());
            }
            if (state.vBlocksInFlight.empty() && staller != -1) {
                if (State(staller)->m_stalling_since == 0us) {
                    State(staller)->m_stalling_since = current_time;
                    LogEvent(BCLog::NET, "peer_block_stall_started",
                             "Stall started peer={peer_id}")
                        .Field(BCLog::LogField::PeerId, staller);
                }
            }
        }
        return false;
    };
    if (need_initial_sync || m_chainman.IsInitialBlockDownload()) {
        LOCK(cs_main);
        if (check_block_sync()) {
            return true;
        }
    } else if (const auto sync_now{SteadyClock::now()};
               sync_now - peer->m_last_block_sync_pass >=
               MAX_BLOCK_SYNC_DEFERRAL) {
        // Stall detection, eviction and block requests only live here, so a
        // busy cs_main can defer them for this peer only so long.
        LOCK(cs_main);
        peer->m_last_block_sync_pass = sync_now;
        if (check_block_sync()) {
            return true;
        }
    } else {
        TRY_LOCK(cs_main, lock_main);
        if (lock_main) {
            peer->m_last_block_sync_pass = sync_now;
            if (check_block_sync()) {
                return true;
            }
        }
    }

    auto addGetDataAndMaybeFlush = [&](uint32_t type, const uint256 &hash) {
        CInv inv(type, hash);
        LogDebug(BCLog::NET, "Requesting %s from peer=%d\n", inv.ToString(),
                 pto->GetId());
        vGetData.push_back(std::move(inv));
        if (vGetData.size() >= MAX_GETDATA_SZ) {
            MakeAndPushMessage(*pto, NetMsgType::GETDATA, std::move(vGetData));
            vGetData.clear();
        }
    };

    //
    // Message: getdata (proof)
    //
    if (m_avalanche) {
        LOCK(cs_proofrequest);
        std::vector<std::pair<NodeId, avalanche::ProofId>> expired;
        auto requestable =
            m_proofrequest.GetRequestable(pto->GetId(), current_time, &expired);
        for (const auto &entry : expired) {
            LogDebug(BCLog::AVALANCHE,
                     "timeout of inflight proof %s from peer=%d\n",
                     entry.second.ToString(), entry.first);
        }
        for (const auto &proofid : requestable) {
            if (!AlreadyHaveProof(proofid)) {
                addGetDataAndMaybeFlush(MSG_AVA_PROOF, proofid);
                m_proofrequest.RequestedData(
                    pto->GetId(), proofid,
                    current_time + PROOF_REQUEST_PARAMS.getdata_interval);
            } else {
                // We have already seen this proof, no need to download.
                // This is just a belt-and-suspenders, as this should
                // already be called whenever a proof becomes
                // AlreadyHaveProof().
                m_proofrequest.ForgetInvId(proofid);
            }
        }
    }

    //
    // Message: getdata (transactions)
    //
    if (TxRequestSize() > 0) {
        // Transactions announced by short id are fetched with getshorttx,
        // one request per epoch.
        std::vector<std::pair<txrelay::EpochKey, std::vector<uint64_t>>>
            short_requests;
        std::vector<TxId> full_requests;
        {
        LOCK(cs_txrequest);
        std::vector<std::pair<NodeId, TxId>> expired;
        auto requestable =
            m_txrequest.GetRequestable(pto->GetId(), current_time, &expired);
        for (const auto &entry : expired) {
            LogEvent(BCLog::NET, "relay_transaction_timeout",
                "timeout of inflight tx {txid} from peer={peer_id}")
            .Field(BCLog::LogField::TxId, entry.second)
            .Field(BCLog::LogField::PeerId, entry.first);
        }
        const auto epochs{m_txrelay_index.Epochs()};
        for (const TxId &txid : requestable) {
            std::optional<uint64_t> short_id;
            const txrelay::EpochKey *epoch{nullptr};
            for (const auto &e : epochs) {
                if ((short_id =
                         txrelay::ParseShortIdRequestKey(txid, e.epoch_id))) {
                    epoch = &e;
                    break;
                }
            }
            if (short_id) {
                if (m_txrelay_index.Find(epoch->epoch_id, *short_id) ==
                    txrelay::TxRelayIndex::Lookup::HAVE) {
                    m_txrequest.ForgetInvId(txid);
                    continue;
                }
                if (m_tx_admission_inflight_shortids.count(txid)) {
                    // Wait for the verdict rather than fetch a second copy.
                    continue;
                }
                auto it{std::find_if(
                    short_requests.begin(), short_requests.end(),
                    [&](const auto &r) { return r.first == *epoch; })};
                if (it == short_requests.end()) {
                    it = short_requests.emplace(short_requests.end(), *epoch,
                                                std::vector<uint64_t>{});
                }
                it->second.push_back(*short_id);
                m_txrequest.RequestedData(
                    pto->GetId(), txid,
                    current_time + SHORTID_REQUEST_PARAMS.getdata_interval);
                continue;
            }
            full_requests.push_back(txid);
        }
        }

        // AlreadyHaveTx and sending take locks of their own, so neither happens
        // under cs_txrequest. The tracker tolerates announcements that went
        // away meanwhile.
        if (!full_requests.empty()) {
            std::vector<bool> have(full_requests.size());
            for (size_t i = 0; i < full_requests.size(); ++i) {
                // Exclude m_recent_rejects_package_reconsiderable: we may be
                // requesting a missing parent that was previously rejected for
                // being too low feerate.
                have[i] = AlreadyHaveTx(full_requests[i],
                                        /*include_reconsiderable=*/false);
            }
            {
                LOCK(cs_txrequest);
                for (size_t i = 0; i < full_requests.size(); ++i) {
                    if (have[i]) {
                        // We have already seen this transaction, no need to
                        // download. This is just a belt-and-suspenders, as this
                        // should already be called whenever a transaction
                        // becomes AlreadyHaveTx().
                        m_txrequest.ForgetInvId(full_requests[i]);
                    } else {
                        m_txrequest.RequestedData(
                            pto->GetId(), full_requests[i],
                            current_time + TX_REQUEST_PARAMS.getdata_interval);
                    }
                }
            }
            for (size_t i = 0; i < full_requests.size(); ++i) {
                if (!have[i]) {
                    addGetDataAndMaybeFlush(MSG_TX, full_requests[i]);
                }
            }
        }

        for (auto &[epoch, short_ids] : short_requests) {
            for (size_t offset = 0; offset < short_ids.size();
                 offset += lotus::v2::net::ShortTxRequest::MAX_SHORT_IDS) {
                lotus::v2::net::ShortTxRequest req;
                req.scope = static_cast<uint8_t>(
                    lotus::v2::net::ReconScope::LIVE_MEMPOOL);
                req.context_id = epoch.epoch_id;
                req.salt_k0 = epoch.k0;
                req.salt_k1 = epoch.k1;
                req.short_ids.assign(
                    short_ids.begin() + offset,
                    short_ids.begin() +
                        std::min(
                            short_ids.size(),
                            offset +
                                lotus::v2::net::ShortTxRequest::MAX_SHORT_IDS));
                MakeAndPushMessage(*pto, NetMsgType::GETSHORTTX, req);
            }
        }
    }

    if (!vGetData.empty()) {
        MakeAndPushMessage(*pto, NetMsgType::GETDATA, vGetData);
    }
    MaybeSendFeefilter(*pto, *peer, current_time);
    return true;
}

bool PeerManagerImpl::ReceivedAvalancheProof(CNode &node, Peer &peer,
                                             const avalanche::ProofRef &proof) {
    AssertLockHeld(NetEventsInterface::g_msgproc_mutex);

    if (!proof) {
        LogError("ReceivedAvalancheProof: proof is null\n");
        return false;
    }

    const avalanche::ProofId &proofid = proof->getId();

    AddKnownProof(peer, proofid);

    if (m_chainman.IsInitialBlockDownload()) {
        // We cannot reliably verify proofs during IBD, so bail out early and
        // keep the inventory as pending so it can be requested when the node
        // has synced.
        return true;
    }

    const NodeId nodeid = node.GetId();

    const bool isStaker = WITH_LOCK(node.cs_avalanche_pubkey,
                                    return node.m_avalanche_pubkey.has_value());
    auto saveProofIfStaker = [this, isStaker](const CNode &node,
                                              const avalanche::ProofId &proofid,
                                              const NodeId nodeid) -> bool {
        if (isStaker) {
            return m_avalanche->withPeerManager(
                [&](avalanche::PeerManager &pm) {
                    return pm.saveRemoteProof(proofid, nodeid, true);
                });
        }

        return false;
    };

    {
        LOCK(cs_proofrequest);
        m_proofrequest.ReceivedResponse(nodeid, proofid);

        if (AlreadyHaveProof(proofid)) {
            m_proofrequest.ForgetInvId(proofid);
            saveProofIfStaker(node, proofid, nodeid);
            return true;
        }
    }

    // registerProof should not be called while cs_proofrequest because it
    // holds cs_main and that creates a potential deadlock during shutdown

    const auto now{GetTime<std::chrono::seconds>()};

    avalanche::ProofRegistrationState state;
    if (m_avalanche->withPeerManager([&](avalanche::PeerManager &pm) {
            return pm.registerProof(proof, state);
        })) {
        WITH_LOCK(cs_proofrequest, m_proofrequest.ForgetInvId(proofid));
        RelayProof(proofid);

        node.m_last_proof_time = now;

        LogDebug(BCLog::NET, "New avalanche proof: peer=%d, proofid %s\n",
                 nodeid, proofid.ToString());
    }

    if (state.GetResult() == avalanche::ProofRegistrationResult::INVALID) {
        m_avalanche->withPeerManager(
            [&](avalanche::PeerManager &pm) { pm.setInvalid(proofid); });
        Misbehaving(peer, node::MisbehaviorReason::AVALANCHE_PROOF,
                    state.GetRejectReason());
        return false;
    }

    // Rate-limit uncached registration failures that still pay for (or follow)
    // full proof verification. Do not setInvalid: the proof may become
    // acceptable later (e.g. missing UTXO appears, stakes mature, preferred
    // conflict is overturned, cooldown elapses).
    const auto result = state.GetResult();
    if (result == avalanche::ProofRegistrationResult::MISSING_UTXO ||
        result == avalanche::ProofRegistrationResult::IMMATURE ||
        result == avalanche::ProofRegistrationResult::CONFLICTING ||
        result == avalanche::ProofRegistrationResult::REJECTED ||
        result == avalanche::ProofRegistrationResult::COOLDOWN_NOT_ELAPSED) {
        auto &times = peer.m_invalid_avaproof_times;
        // Drop timestamps older than AVALANCHE_INVALID_AVAPROOFS_INTERVAL
        times.erase(
            times.begin(),
            std::find_if(times.begin(), times.end(), [now](const auto &t) {
                return t > now - AVALANCHE_INVALID_AVAPROOFS_INTERVAL;
            }));
        times.push_back(now);
        if (times.size() >= AVALANCHE_MAX_INVALID_AVAPROOFS) {
            Misbehaving(peer, "too-many-invalid-avaproofs");
            return false;
        }
    }

    // Unlike other reasons we can expect lots of peers to send a proof that we
    // have dangling. In this case we don't want to print a lot of useless debug
    // message, the proof will be polled as soon as it's considered again.
    if (!m_avalanche->reconcileOrFinalize(proof) &&
        state.GetResult() != avalanche::ProofRegistrationResult::DANGLING) {
        LogDebug(BCLog::AVALANCHE,
                 "Not polling the avalanche proof (%s): peer=%d, proofid %s\n",
                 state.IsValid() ? "not-worth-polling"
                                 : state.GetRejectReason(),
                 nodeid, proofid.ToString());
    }

    saveProofIfStaker(node, proofid, nodeid);
    return true;
}
