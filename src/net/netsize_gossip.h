// Copyright (c) 2026 The Lotus developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NET_NETSIZE_GOSSIP_H
#define BITCOIN_NET_NETSIZE_GOSSIP_H

#include <net/netsize.h>
#include <nodeid.h>
#include <sync.h>

#include <atomic>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <utility>
#include <vector>

class CBlockIndex;

namespace netsize {

/** Blocks of the active chain, from the tip down, whose minima are kept */
static constexpr int WINDOW_BLOCKS{64};
/**
 * A block counts towards the estimate only this many blocks below the tip:
 * the newest minima are still spreading.
 */
static constexpr int SETTLED_DEPTH{3};
/** Fewer settled blocks with a minimum than this: no estimate */
static constexpr size_t MIN_ESTIMATE_BLOCKS{16};

struct Estimate {
    //! Estimated number of nodes; nullopt with too few blocks
    std::optional<double> size;
    //! Settled blocks with a minimum (the blocks behind the estimate)
    size_t blocks{0};
    //! Of those, the blocks whose minimum is another node's: with none, the
    //! estimate counts this node alone (no peer speaks this message, or none
    //! has been heard from yet)
    size_t others{0};
};

/**
 * The estimate from per-block minima (id fractions in [0, 1)): with fewer
 * than MIN_ESTIMATE_BLOCKS no estimate; else, for the median minimum m,
 * T = ln 2 / -ln(1 - m), the number of uniform ids whose smallest has
 * median m. (For large T this is ln 2 times the median of the per-block
 * 1/min - 1; the median itself would overstate T by 1/ln 2.) A median
 * ignores a few blocks with a false small id.
 */
Estimate EstimateFromMinima(std::vector<double> minima);

enum class ClaimResult {
    //! Smaller than the best known for its block: kept and passed on
    IMPROVED,
    //! Not smaller than the best known: ignored (not checked, no penalty)
    NOT_IMPROVED,
    //! For a block not in the window: dropped silently
    UNKNOWN_BLOCK,
    //! Its proof is bad: the sender misbehaves
    BAD_PROOF,
};

/**
 * Per block of the window, the smallest valid claim seen; per peer that
 * understands the message, the smallest id it is known to have for each
 * block. A claim goes to a peer only when it is smaller than that, so a
 * node passes on improvements only (about ln T messages per node per
 * block). Claims for the tip itself wait for the next block, so that peers
 * have connected the block when its claims arrive. Memory: WINDOW_BLOCKS claims, and at most WINDOW_BLOCKS ids per
 * peer.
 */
class Gossip {
public:
    using SendFn = std::function<void(NodeId, const Claim &)>;

    Gossip(CKey key, SendFn send);

    /**
     * A peer that understands the message: it is sent the current minima.
     * inbound: the connection's direction, for the peer counts.
     */
    void AddPeer(NodeId peer, bool inbound = false)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    void RemovePeer(NodeId peer) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /**
     * The active chain's tip changed: the window follows it, and the node
     * claims each block that entered the window.
     */
    void OnTip(const CBlockIndex &tip) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /** A claim from a peer */
    ClaimResult OnClaim(NodeId from, const Claim &claim)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    Estimate GetEstimate() const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    struct BlockMinimum {
        BlockHash block;
        int height{0};
        //! nullopt before any claim
        std::optional<arith_uint256> min_id;
        //! The minimum is this node's own claim
        bool own{false};
    };
    /** The window, newest first */
    std::vector<BlockMinimum> GetMinima() const
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    const Point &PubKey() const { return m_pubkey; }

    //! Claims sent and received (getnetworksizeinfo, /metrics)
    std::atomic<uint64_t> m_sent{0};
    std::atomic<uint64_t> m_received{0};
    //! Received claims by what checking them took; they add up to m_received.
    //! Dropped before the proof check: they improve nothing, or name a block
    //! outside the window.
    std::atomic<uint64_t> m_unverified{0};
    //! Proof checked and good (an improvement, unless a better claim or a
    //! window move came meanwhile)
    std::atomic<uint64_t> m_verified{0};
    //! Proof checked and bad: the sender is punished
    std::atomic<uint64_t> m_bad_proof{0};
    //! Times a block's minimum changed: own claims and received ones
    std::atomic<uint64_t> m_minimum_changes{0};
    //! Wall time spent checking received claims' proofs, in nanoseconds
    std::atomic<uint64_t> m_verify_ns{0};
    //! Peers that understand the message, by direction
    std::atomic<uint64_t> m_peers_inbound{0};
    std::atomic<uint64_t> m_peers_outbound{0};

private:
    struct Slot {
        int height{0};
        std::optional<Claim> best;
        arith_uint256 best_id;
    };

    /** Take a checked claim if it improves its block; true if it did */
    bool Improve(const Claim &claim, const arith_uint256 &id)
        EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    /** Queue for each peer the minima it lacks (of `only`, or all) */
    void Collect(std::vector<std::pair<NodeId, Claim>> &out,
                 const BlockHash *only, std::optional<NodeId> peer)
        EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    void Send(const std::vector<std::pair<NodeId, Claim>> &out);

    const CKey m_key;
    const Point m_pubkey;
    const SendFn m_send;

    mutable Mutex m_mutex;
    int m_tip_height GUARDED_BY(m_mutex){-1};
    std::map<BlockHash, Slot> m_window GUARDED_BY(m_mutex);
    std::map<NodeId, std::map<BlockHash, arith_uint256>>
        m_peer_known GUARDED_BY(m_mutex);
    //! The peers of m_peer_known that connected to us
    std::set<NodeId> m_peer_inbound GUARDED_BY(m_mutex);
};

namespace detail {
    inline std::atomic<Gossip *> g_gossip{nullptr};
}
/** The node's gossip, or null (tests, or before init): one atomic load */
inline Gossip *GetGossip() noexcept {
    return detail::g_gossip.load(std::memory_order_acquire);
}
inline void SetGossip(Gossip *gossip) noexcept {
    detail::g_gossip.store(gossip, std::memory_order_release);
}

} // namespace netsize

#endif // BITCOIN_NET_NETSIZE_GOSSIP_H
